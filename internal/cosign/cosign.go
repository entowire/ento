// Package cosign is a network's co-signer (constitution 8.3 to 8.8), and how control nodes ask
// co-signers for their signatures.
//
// A co-signer keeps an Ed25519 key it makes itself, in its own state directory, on first start: the
// key never leaves it (8.7). It signs the statement of a network's rights (package signed) only for
// its network and only when the count goes up, or when it is the statement it signed last again: it
// never signs two different rights with one count, nor rights older than ones it signed.
//
// For now (0.67) it signs what its control nodes propose, unchecked: devices compare what it signed
// with their maps and say where they differ, and use nothing of it. Since 0.68 a proposal carries
// its leaves: the co-signer checks that they make the root it signs, keeps them, and works out what
// changed since the rights it signed last, each change with the authority that will have to sign
// it (Change.Needs): it logs them, and signs all the same. Signing only what that authority signed
// (8.4), and agreeing with the other co-signers on their order (8.7), come next.
package cosign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
	"entowire.com/ento/internal/sshsig"
)

// Files in a co-signer's state directory.
const (
	keyFile    = "cosign.key"         // its Ed25519 private key's seed, base64
	lastFile   = "cosign.json"        // the last statement it signed
	leavesFile = "cosign-leaves.json" // the leaves of the last rights it signed
	usedFile   = "cosign-used.json"   // the nonces of the signed changes it took, with when
	provenFile = "cosign-proven.json" // the last proven sign-in of each person on each device
)

// reopenWithin is how long after a sign-in a passkey proved a session of that person on that
// device may come back without a new proof (store.PersonReopen: a sign-in approval reopens it).
const reopenWithin = 7 * 24 * time.Hour

// Proposal is what control nodes ask a co-signer to sign: the statement, and the leaves whose tree
// has its root.
type Proposal struct {
	Statement signed.Statement `json:"statement"`
	Leaves    []signed.Leaf    `json:"leaves"`
	// Changes are the changes people signed lately (ChangesKept), whatever they changed: the
	// co-signer finds those that sign what changed since the rights it signed last (0.69).
	Changes []api.SignedChange `json:"changes,omitempty"`
	// Sessions are the sign-ins' proofs of the same time (0.69).
	Sessions []api.SessionProof `json:"sessions,omitempty"`
	// Base is the last rights a majority of the co-signers signed, with their leaves (0.69): a
	// co-signer that is behind (it was down) takes them as the rights it checks changes against,
	// once it has checked those signatures (Server.Peers).
	Base *Base `json:"base,omitempty"`
}

// Base is signed rights with their leaves.
type Base struct {
	Signed signed.Signed `json:"signed"`
	Leaves []signed.Leaf `json:"leaves"`
}

// ChangesKept is how long control nodes keep signed changes for the co-signers, and how long a
// co-signer remembers the nonces it used: longer than a change is good for (a setup link's day).
const ChangesKept = 25 * time.Hour

// changeLife is how long a signed change is good for, from its time.
const changeLife = 15 * time.Minute

// Answer is a co-signer's answer to a proposal: its signature, and what changed since the rights it
// signed last.
type Answer struct {
	Signature signed.Signature `json:"signature"`
	Changes   []Change         `json:"changes,omitempty"`
}

// A Change of rights: what changed (a leaf added, removed or changed), and the authority that will
// have to sign it (constitution 8.4).
type Change struct {
	ID    string          `json:"-"`     // the leaf's identity (leafIdentity)
	Body  json.RawMessage `json:"-"`     // the leaf now (nil: removed)
	What  string          `json:"what"`  // "device KEY added", "rule {...} removed", ...
	Needs string          `json:"needs"` // NeedsAdmin, NeedsInvitation, ...
	// SignedBy names who signed it, as the rights signed last have them (0.69): "" when no change
	// a person signed does.
	SignedBy string `json:"signed_by,omitempty"`
}

// Authorities a change needs (Change.Needs).
const (
	NeedsAdmin      = "an administrator's key"
	NeedsInvitation = "an invitation an administrator signed"
	NeedsSignIn     = "the person's key or outside provider"
	NeedsSessionEnd = "the session's limits"
	NeedsPosture    = "the device's posture reports"
	NeedsNothing    = "nothing (it only takes away)"
	NeedsSetup      = "a setup link an administrator signed"
	NeedsGroups     = "the person's groups, as signed"
	NeedsOwner      = "the network's owner: its offline key"
)

// PathSign is where a co-signer signs a proposal (POST Proposal, answered with an Answer); PathKey
// answers with its public key (GET, text).
const (
	PathSign = "/v1/cosign/sign"
	PathKey  = "/v1/cosign/key"
)

// Errors of Sign.
var (
	ErrNetwork = errors.New("a statement for another network")
	ErrOlder   = errors.New("a statement older than one signed")
	ErrFork    = errors.New("another statement with a count already signed")
	ErrLeaves  = errors.New("leaves that do not make the statement's root")
)

// Server is a co-signer.
type Server struct {
	dir     string
	network string
	key     ed25519.PrivateKey
	logf    func(string, ...any)

	// peers are every co-signer's key of the network (its own too): a majority of them signs the
	// rights it catches up with (Proposal.Base). None: it never catches up.
	peers []string
	// enforce: it signs no rights in which a change lacks the signature it needs (constitution
	// 8.4); without it (shadow), it signs them all the same and logs what was not signed.
	enforce bool

	mu     sync.Mutex
	last   *signed.Statement
	leaves map[string]signed.Leaf // the last rights', by identity (leafIdentity)
	used   map[string]time.Time   // the nonces of the signed changes it took, and when
	// proven is when a passkey last proved a sign-in of a person on a device ("device person").
	proven map[string]time.Time
	// majority is the newest rights a majority signed, with their leaves (fresh.go, 0.72).
	majority *majority
	// onMajority is told the leaves of each newer rights a majority signed (the node's peers).
	onMajority func([]signed.Leaf)
}

// Open opens the co-signer of network whose state is in dir, making its key on first start.
func Open(dir, network string, logf func(string, ...any)) (*Server, error) {
	if network == "" {
		return nil, errors.New("a co-signer needs its network's name")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Server{dir: dir, network: network, logf: logf}
	b, err := os.ReadFile(filepath.Join(dir, keyFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := writeFile(filepath.Join(dir, keyFile), []byte(base64.StdEncoding.EncodeToString(seed)+"\n")); err != nil {
			return nil, err
		}
		s.key = ed25519.NewKeyFromSeed(seed)
		logf("co-signer of %s: made its key %s", network, s.PublicKey())
	case err != nil:
		return nil, err
	default:
		seed, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: not a co-signer's key", filepath.Join(dir, keyFile))
		}
		s.key = ed25519.NewKeyFromSeed(seed)
	}
	if b, err := os.ReadFile(filepath.Join(dir, lastFile)); err == nil {
		var st signed.Statement
		if err := json.Unmarshal(b, &st); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, lastFile), err)
		}
		s.last = &st
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, provenFile)); err == nil {
		if err := json.Unmarshal(b, &s.proven); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, provenFile), err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, usedFile)); err == nil {
		if err := json.Unmarshal(b, &s.used); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, usedFile), err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, majorityFile)); err == nil {
		if err := json.Unmarshal(b, &s.majority); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, majorityFile), err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, leavesFile)); err == nil {
		var ls []signed.Leaf
		if err := json.Unmarshal(b, &ls); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, leavesFile), err)
		}
		s.leaves = byIdentity(ls)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

// leafIdentity is what a leaf is about, whatever it says of it: a device by its key, a session or a
// posture by its device, a route by its name; a rule is its whole form.
func leafIdentity(l signed.Leaf) string {
	var v struct {
		Key     string `json:"key"`
		Device  string `json:"device"`
		Name    string `json:"name"`
		Subject string `json:"subject"`
		Zone    string `json:"zone"`
	}
	_ = json.Unmarshal(l.Body, &v)
	switch l.Kind {
	case signed.KindDevice, signed.KindInvite, signed.KindNode:
		return l.Kind + " " + v.Key
	case signed.KindSession, signed.KindPosture:
		return l.Kind + " " + v.Device
	case signed.KindRoute, signed.KindName:
		return l.Kind + " " + v.Name
	case signed.KindZone:
		return l.Kind + " " + v.Zone
	case signed.KindPerson:
		return l.Kind + " " + v.Subject
	case signed.KindRoles, signed.KindNetwork:
		return l.Kind + " "
	}
	return l.Kind + " " + string(l.Body)
}

func byIdentity(ls []signed.Leaf) map[string]signed.Leaf {
	out := make(map[string]signed.Leaf, len(ls))
	for _, l := range ls {
		out[leafIdentity(l)] = l
	}
	return out
}

// needs is the authority a change of a leaf of kind needs: added, removed, or changed.
func needs(kind, what string) string {
	switch {
	case kind == signed.KindDevice && what == "added":
		return NeedsInvitation
	case what == "removed" && (kind == signed.KindInvite || kind == signed.KindPosture):
		return NeedsNothing
	case kind == signed.KindRoles || kind == signed.KindNetwork || kind == signed.KindNode:
		return NeedsOwner
	case kind == signed.KindSession && what == "removed":
		return NeedsSessionEnd
	case kind == signed.KindSession:
		return NeedsSignIn
	case kind == signed.KindPosture:
		return NeedsPosture
	}
	return NeedsAdmin
}

// personGroups says whether a session's groups are its person's, as the new rights have them
// (whose own change is checked as any other): "the person's groups", or "".
func personGroups(body []byte, now map[string]signed.Leaf) string {
	var sess api.SessionLeaf
	var person api.PersonLeaf
	if json.Unmarshal(body, &sess) != nil || !leafOf(now, signed.KindPerson+" "+sess.Person, &person) || person.Disabled {
		return ""
	}
	if slices.Equal(slices.Sorted(slices.Values(sess.Groups)), person.Groups) {
		return "the person's groups"
	}
	return ""
}

// free reports whether a change needs no one's signature: it only takes away (an invitation or a
// posture gone, a session ended by its limits).
func free(c Change) bool { return c.Needs == NeedsNothing || c.Needs == NeedsSessionEnd }

// needsOf is needs, knowing the leaf before and after: a person added without keys or passkeys
// signs nothing and signs in nowhere (nothing); one whose passkeys only went needs nothing, one whose
// passkeys only came needs a setup link; a session whose person stays and only its groups changed
// needs them to be that person's groups.
func needsOf(kind, what string, before, after []byte) string {
	switch kind {
	case signed.KindPerson:
		var b, a api.PersonLeaf
		_ = json.Unmarshal(before, &b)
		_ = json.Unmarshal(after, &a)
		same := func(x, y api.PersonLeaf) bool {
			x.Passkeys, y.Passkeys = nil, nil
			p, _ := json.Marshal(x)
			q, _ := json.Marshal(y)
			return bytes.Equal(p, q)
		}
		switch {
		case what == "added" && len(a.Keys) == 0 && len(a.Passkeys) == 0:
			return NeedsNothing
		case what == "changed" && same(b, a) && passkeysWithin(a.Passkeys, b.Passkeys):
			return NeedsNothing
		case what == "changed" && same(b, a) && passkeysWithin(b.Passkeys, a.Passkeys):
			return NeedsSetup
		}
	case signed.KindSession:
		if what == "changed" {
			var b, a api.SessionLeaf
			if json.Unmarshal(before, &b) == nil && json.Unmarshal(after, &a) == nil && a.Person == b.Person {
				return NeedsGroups
			}
		}
	}
	return needs(kind, what)
}

// passkeysWithin reports whether every passkey of a is in b.
func passkeysWithin(a, b []api.PasskeyKey) bool {
	for _, k := range a {
		if !slices.Contains(b, k) {
			return false
		}
	}
	return true
}

// changes is what changed from the leaves before to those now, sorted.
func changes(before, now map[string]signed.Leaf) []Change {
	var out []Change
	for id, l := range now {
		switch b, ok := before[id]; {
		case !ok:
			out = append(out, Change{ID: id, Body: l.Body, What: id + " added", Needs: needsOf(l.Kind, "added", nil, l.Body)})
		case !bytes.Equal(b.Body, l.Body):
			out = append(out, Change{ID: id, Body: l.Body, What: id + " changed", Needs: needsOf(l.Kind, "changed", b.Body, l.Body)})
		}
	}
	for id, l := range before {
		if _, ok := now[id]; !ok {
			out = append(out, Change{ID: id, What: id + " removed", Needs: needs(l.Kind, "removed")})
		}
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.What, b.What) })
	return out
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SetPeers names every co-signer of the network by its key, this one's too (Proposal.Base).
func (s *Server) SetPeers(keys []string) { s.peers = keys }

// Enforce makes it refuse rights in which a change is not signed as it needs to be.
func (s *Server) Enforce(on bool) { s.enforce = on }

// ErrUnsigned: rights in which a change is not signed as it needs to be (Enforce).
var ErrUnsigned = errors.New("a change is not signed by whom it should be")

// catchUp takes base as the rights to check changes against, if they are newer than the last it
// signed, a majority of its peers signed them, and their leaves make their root (s locked).
func (s *Server) catchUp(base *Base) error {
	if base == nil || len(s.peers) == 0 || s.last != nil && base.Signed.Statement.Count <= s.last.Count {
		return nil
	}
	st := base.Signed.Statement
	if err := signed.Verify(base.Signed, s.network, s.peers, nil); err != nil {
		return fmt.Errorf("the rights to catch up with: %w", err)
	}
	if signed.NewTree(base.Leaves).Root() != st.Root {
		return errors.New("the rights to catch up with: leaves that do not make their root")
	}
	ls, _ := json.Marshal(base.Leaves)
	if err := writeFile(filepath.Join(s.dir, leavesFile), ls); err != nil {
		return err
	}
	b, _ := json.Marshal(st)
	if err := writeFile(filepath.Join(s.dir, lastFile), b); err != nil {
		return err
	}
	was := uint64(0)
	if s.last != nil {
		was = s.last.Count
	}
	s.last, s.leaves = &st, byIdentity(base.Leaves)
	if err := s.keepMajority(base.Signed, base.Leaves); err != nil {
		return err
	}
	s.logf("co-signer of %s: caught up from rights %d to rights %d, which a majority signed", s.network, was, st.Count)
	return nil
}

// PublicKey is the co-signer's public key, base64 (what its network's devices know it by).
func (s *Server) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

// Sign signs p's statement, if it may: for its network, its leaves making its root, a higher count
// than the last it signed, or that same statement again. The statement and its leaves are kept
// before the signature is given.
func (s *Server) Sign(p Proposal) (Answer, error) {
	st := p.Statement
	if st.Network != s.network {
		return Answer{}, ErrNetwork
	}
	if signed.NewTree(p.Leaves).Root() != st.Root {
		return Answer{}, ErrLeaves
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.catchUp(p.Base); err != nil {
		s.logf("co-signer of %s: %v", s.network, err)
	}
	if l := s.last; l != nil {
		switch {
		case st == *l:
			return Answer{Signature: signed.Sign(st, s.key)}, nil
		case st.Count < l.Count:
			return Answer{}, ErrOlder
		case st.Count == l.Count:
			return Answer{}, ErrFork
		}
	}
	now := byIdentity(p.Leaves)
	if len(now) != len(p.Leaves) {
		return Answer{}, ErrLeaves // two leaves about one thing
	}
	ls, _ := json.Marshal(p.Leaves)
	if err := writeFile(filepath.Join(s.dir, leavesFile), ls); err != nil {
		return Answer{}, err
	}
	b, _ := json.Marshal(st)
	if err := writeFile(filepath.Join(s.dir, lastFile), b); err != nil {
		return Answer{}, err
	}
	ch := changes(s.leaves, now)
	if s.last == nil {
		ch = nil // the first rights it signs: nothing to compare with
	}
	s.signedBy(ch, p.Changes, time.Now())
	for i, c := range ch {
		switch {
		case c.Needs == NeedsSignIn && c.Body != nil:
			ch[i].SignedBy = s.sessionBy(c.Body, p.Sessions, time.Now())
			if ch[i].SignedBy == "" {
				ch[i].SignedBy = s.reopened(c.Body, time.Now())
			}
		case c.Needs == NeedsGroups:
			ch[i].SignedBy = personGroups(c.Body, now)
		}
	}
	if s.enforce {
		var missing []string
		for _, c := range ch {
			if c.SignedBy == "" && !free(c) {
				missing = append(missing, c.What+" (needs "+c.Needs+")")
			}
		}
		if len(missing) > 0 {
			s.logf("co-signer of %s: refused rights %d: %s", s.network, st.Count, strings.Join(missing, "; "))
			return Answer{Changes: ch}, fmt.Errorf("%w: %s", ErrUnsigned, strings.Join(missing, "; "))
		}
	}
	if u, err := json.Marshal(s.used); err == nil {
		if err := writeFile(filepath.Join(s.dir, usedFile), u); err != nil {
			return Answer{}, err
		}
	}
	if u, err := json.Marshal(s.proven); err == nil {
		if err := writeFile(filepath.Join(s.dir, provenFile), u); err != nil {
			return Answer{}, err
		}
	}
	s.last, s.leaves = &st, now
	for _, c := range ch {
		if c.SignedBy != "" {
			s.logf("co-signer of %s: rights %d: %s (signed by %s)", s.network, st.Count, c.What, c.SignedBy)
		} else if free(c) {
			s.logf("co-signer of %s: rights %d: %s (%s)", s.network, st.Count, c.What, c.Needs)
		} else if !s.enforce {
			s.logf("co-signer of %s: rights %d: %s (needs %s; not signed, signed all the same for now)", s.network, st.Count, c.What, c.Needs)
		}
	}
	return Answer{Signature: signed.Sign(st, s.key), Changes: ch}, nil
}

// Handler serves PathSign, PathFresh and PathKey, to the control nodes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathKey, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, s.PublicKey()+"\n")
	})
	mux.HandleFunc("POST "+PathFresh, func(w http.ResponseWriter, r *http.Request) {
		var sg signed.Signed
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&sg); err != nil {
			http.Error(w, "unreadable signed rights", http.StatusBadRequest)
			return
		}
		f, err := s.Fresh(sg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(f)
	})
	mux.HandleFunc("POST "+PathSign, func(w http.ResponseWriter, r *http.Request) {
		var p Proposal
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProposal)).Decode(&p); err != nil {
			http.Error(w, "unreadable proposal", http.StatusBadRequest)
			return
		}
		a, err := s.Sign(p)
		if err != nil {
			s.logf("co-signer of %s: refused count %d: %v", s.network, p.Statement.Count, err)
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a)
	})
	return mux
}

// maxProposal is the largest proposal a co-signer reads.
const maxProposal = 64 << 20

// Collect asks every co-signer (their URLs) to sign p, at once, and returns the answers it got
// within the context's time, with why each other one is missing.
func Collect(ctx context.Context, client *http.Client, urls []string, p Proposal) ([]Answer, []error) {
	body, _ := json.Marshal(p)
	type result struct {
		a   Answer
		err error
	}
	out := make(chan result, len(urls))
	for _, u := range urls {
		go func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+PathSign, bytes.NewReader(body))
			if err != nil {
				out <- result{err: err}
				return
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := client.Do(req)
			if err != nil {
				out <- result{err: err}
				return
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
			if res.StatusCode != http.StatusOK {
				out <- result{err: fmt.Errorf("%s: HTTP %d %s", u, res.StatusCode, bytes.TrimSpace(b))}
				return
			}
			var a Answer
			if err := json.Unmarshal(b, &a); err != nil {
				out <- result{err: fmt.Errorf("%s: %w", u, err)}
				return
			}
			out <- result{a: a}
		}()
	}
	var answers []Answer
	var errs []error
	for range urls {
		r := <-out
		if r.err != nil {
			errs = append(errs, r.err)
		} else {
			answers = append(answers, r.a)
		}
	}
	return answers, errs
}

// Timeout is how long control nodes wait for the co-signers' signatures.
const Timeout = 3 * time.Second

// Roles a change takes (constitution 4.1, 4.7): operation (a person in admins or operators on a
// device in admin or operator) changes devices, invitations and rules; full administration (admins
// on admin) everything, and alone what touches a role group, a route or an exit, a name, or a
// person's keys.
const (
	roleNone = iota
	roleOperation
	roleFull
)

// roles are the network's role groups, as the rights signed last have them (s locked; api.RolesLeaf),
// or the constitution's (3.3) when they have none.
func (s *Server) roles() api.RolesLeaf {
	var r api.RolesLeaf
	if !leafOf(s.leaves, signed.KindRoles+" ", &r) {
		r = api.RolesLeaf{AdminDevices: []string{"device:admin"}, OperatorDevices: []string{"device:operator"},
			AdminPeople: []string{"admins"}, OperatorPeople: []string{"operators"}}
	}
	return r
}

// required is the role a change of a leaf of kind takes, from body before to body after (nil: none).
func (s *Server) required(kind string, before, after []byte) int {
	roles := s.roles()
	deviceRoleGroups := append(slices.Clone(roles.AdminDevices), roles.OperatorDevices...)
	switch kind {
	case signed.KindRule:
		return roleOperation
	case signed.KindInvite:
		var o api.InvitationOp
		if json.Unmarshal(after, &o) == nil && (o.Admin || slices.ContainsFunc(o.Groups, func(g string) bool { return slices.Contains(deviceRoleGroups, g) })) {
			return roleFull
		}
		return roleOperation
	case signed.KindDevice:
		for _, b := range [][]byte{before, after} {
			var d api.DeviceLeaf
			if json.Unmarshal(b, &d) == nil && slices.ContainsFunc(d.Groups, func(g string) bool { return slices.Contains(deviceRoleGroups, g) }) {
				return roleFull
			}
		}
		return roleOperation
	}
	return roleFull
}

// signedBy finds, for each change that needs an administrator's key (or an invitation), a signed
// change that makes it and holds, as the rights signed last have it (s.leaves, s locked): its
// signature is by a key of its person, who is signed in on its device with a role that allows it,
// and it is recent and its nonce not used before; it makes the change when it sets that leaf to
// what it now is, or removes it. A change it covers is marked with who signed it, and the nonce of
// each signed change that covered one is kept (one kept but not made yet stays usable).
func (s *Server) signedBy(ch []Change, signedChanges []api.SignedChange, now time.Time) {
	for n, at := range s.used {
		if now.Sub(at) > ChangesKept {
			delete(s.used, n)
		}
	}
	type by struct {
		body  json.RawMessage
		who   string
		nonce string
	}
	set := map[string]by{}
	removed := map[string]by{}
	var invites []by           // InvitationOps: each makes one invitation
	var setups []by            // SetupOps: each lets one person add passkeys
	var plains []by            // PlainOps: each adds one plain WireGuard peer
	taken := map[string]bool{} // nonces of the changes that made one of ch
	for _, sc := range signedChanges {
		who, role, err := s.checkChange(sc, now)
		if err != nil {
			continue
		}
		recent := time.Unix(sc.Change.Time, 0).After(now.Add(-changeLife))
		for _, op := range sc.Change.Ops {
			if !recent && op.Kind != signed.KindSetup && op.Kind != signed.KindInvite {
				continue // a change is made within minutes of being signed; a setup link or an invitation lasts
			}
			id := leafIdentity(signed.Leaf{Kind: op.Kind, Body: op.Body})
			if role < s.required(op.Kind, s.leaves[id].Body, op.Body) {
				s.logf("co-signer of %s: %s: signed by %s, whose role does not allow it", s.network, id, who)
				continue
			}
			switch {
			case op.Kind == signed.KindPlain && op.Op == api.ChangeSet:
				plains = append(plains, by{op.Body, who, sc.Change.Nonce})
			case op.Kind == signed.KindSetup && op.Op == api.ChangeSet:
				var o api.SetupOp
				if json.Unmarshal(op.Body, &o) == nil {
					o.TTL += sc.Change.Time
					b, _ := json.Marshal(o)
					setups = append(setups, by{b, who, sc.Change.Nonce})
				}
			case op.Kind == signed.KindInvite && op.Op == api.ChangeSet:
				var o api.InvitationOp
				if json.Unmarshal(op.Body, &o) == nil {
					o.TTL += sc.Change.Time // until when, at most
					b, _ := json.Marshal(o)
					invites = append(invites, by{b, who, sc.Change.Nonce})
				}
			case op.Op == api.ChangeSet:
				set[id] = by{op.Body, who, sc.Change.Nonce}
			case op.Op == api.ChangeRemove:
				removed[id] = by{nil, who, sc.Change.Nonce}
			}
		}
	}
	for i, c := range ch {
		if c.Needs == NeedsSetup {
			var p api.PersonLeaf
			_ = json.Unmarshal(c.Body, &p)
			for _, x := range setups {
				var o api.SetupOp // TTL: until when
				if json.Unmarshal(x.body, &o) == nil && p.Email != "" && strings.EqualFold(o.Email, p.Email) && now.Unix() <= o.TTL {
					ch[i].SignedBy, taken[x.nonce] = "a setup link signed by "+x.who, true
					break
				}
			}
			continue
		}
		if c.Needs != NeedsAdmin && c.Needs != NeedsInvitation {
			continue
		}
		if strings.HasPrefix(c.ID, signed.KindInvite+" ") && c.Body != nil {
			var l api.InvitationLeaf
			_ = json.Unmarshal(c.Body, &l)
			for j, x := range invites {
				var o api.InvitationOp // TTL: until when
				if x.who == "" || json.Unmarshal(x.body, &o) != nil {
					continue
				}
				if slices.Equal(o.Groups, l.Groups) && o.Approve == l.Approve && o.Admin == l.Admin && l.Expires <= o.TTL+60 {
					ch[i].SignedBy, taken[x.nonce] = x.who, true
					invites[j].who = "" // one invitation each
					break
				}
			}
			continue
		}
		if c.Needs == NeedsInvitation && c.Body != nil {
			var d api.DeviceLeaf
			if json.Unmarshal(c.Body, &d) == nil && d.Via != "" { // a plain WireGuard peer: an administrator added it
				for j, x := range plains {
					var o api.PlainOp
					if x.who == "" || json.Unmarshal(x.body, &o) != nil {
						continue
					}
					if o.Via == d.Via && slices.Equal(o.Groups, d.Groups) && (o.PublicKey == "" || o.PublicKey == d.Key) {
						ch[i].SignedBy, taken[x.nonce] = x.who, true
						plains[j].who = ""
						break
					}
				}
				continue
			}
			if by := s.invited(c.Body, now); by != "" {
				ch[i].SignedBy = by
				continue
			}
		}
		if x, ok := removed[c.ID]; ok && c.Body == nil {
			ch[i].SignedBy, taken[x.nonce] = x.who, true
		} else if x, ok := set[c.ID]; ok && c.Body != nil && sameJSON(x.body, c.Body) {
			ch[i].SignedBy, taken[x.nonce] = x.who, true
		}
	}
	if s.used == nil {
		s.used = map[string]time.Time{}
	}
	for n := range taken {
		s.used[n] = now
	}
}

// invited says which invitation of the rights signed last (s locked) admitted a device whose leaf
// is body: one it names, valid now, that gives it what it has, no more. "" when none does.
func (s *Server) invited(body []byte, now time.Time) string {
	var d api.DeviceLeaf
	var inv api.InvitationLeaf
	if json.Unmarshal(body, &d) != nil || d.Invitation == "" || !leafOf(s.leaves, signed.KindInvite+" "+d.Invitation, &inv) {
		return ""
	}
	if now.Unix() > inv.Expires+60 || !slices.Equal(d.Groups, inv.Groups) || d.Approved && !inv.Approve {
		return ""
	}
	return "the invitation " + d.Invitation
}

// sameJSON reports whether a and b are the same JSON (as Go marshals what it reads of them).
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	p, _ := json.Marshal(x)
	q, _ := json.Marshal(y)
	return bytes.Equal(p, q)
}

// checkChange checks a signed change against the rights signed last (s locked) and returns who
// signed it ("NAME on DEVICE") and the role they have there.
func (s *Server) checkChange(sc api.SignedChange, now time.Time) (string, int, error) {
	c := sc.Change
	at := time.Unix(c.Time, 0)
	switch {
	case c.Network != s.network:
		return "", 0, ErrNetwork
	case at.Before(now.Add(-ChangesKept)) || at.After(now.Add(time.Minute)):
		return "", 0, errors.New("too old, or from the future")
	case c.Nonce == "" || !s.used[c.Nonce].IsZero():
		return "", 0, errors.New("its nonce is used")
	}
	var person api.PersonLeaf
	var session api.SessionLeaf
	var device api.DeviceLeaf
	if !leafOf(s.leaves, signed.KindPerson+" "+c.Person, &person) {
		return "", 0, errors.New("by someone without keys")
	}
	if !leafOf(s.leaves, signed.KindSession+" "+c.Device, &session) || session.Person != c.Person {
		return "", 0, errors.New("by someone not signed in on that device")
	}
	if !leafOf(s.leaves, signed.KindDevice+" "+c.Device, &device) {
		return "", 0, errors.New("from a device the rights do not have")
	}
	roles := s.roles()
	inAny := func(groups, of []string) bool {
		return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(of, g) })
	}
	role := roleNone
	switch {
	case inAny(session.Groups, roles.AdminPeople) && inAny(device.Groups, roles.AdminDevices):
		role = roleFull
	case inAny(session.Groups, append(slices.Clone(roles.AdminPeople), roles.OperatorPeople...)) &&
		inAny(device.Groups, append(slices.Clone(roles.AdminDevices), roles.OperatorDevices...)):
		role = roleOperation
	default:
		return "", 0, errors.New("by someone whose role does not allow it")
	}
	if err := ChangeSignedBy(sc, person); err != nil {
		return "", 0, err
	}
	return c.Person + " on " + c.Device, role, nil
}

// leafOf decodes the leaf with identity id into v.
func leafOf(leaves map[string]signed.Leaf, id string, v any) bool {
	l, ok := leaves[id]
	return ok && json.Unmarshal(l.Body, v) == nil
}

// ChangeSignedBy checks that sc's signature is one of person's keys': an SSH key's of the change,
// or a passkey's assertion of its challenge (api.ChangeChallenge).
func ChangeSignedBy(sc api.SignedChange, person api.PersonLeaf) error {
	if sc.Passkey != nil {
		i := slices.IndexFunc(person.Passkeys, func(k api.PasskeyKey) bool { return k.ID == sc.Passkey.Credential })
		if i < 0 {
			return errors.New("signed by a passkey that is not the person's")
		}
		return VerifyAssertion(api.ChangeChallenge(sc.Change), *sc.Passkey, person.Passkeys[i])
	}
	msg, _ := json.Marshal(sc.Change)
	_, err := sshsig.Verify([]byte(sc.Signature), msg, api.ChangeNamespace, person.Keys)
	return err
}
