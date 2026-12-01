package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/cosign"
	"entowire.com/ento/internal/signed"
	"entowire.com/ento/internal/store"
)

// Signed rights, in shadow (0.67; constitution 8.3 to 8.8, the co-signers' second step). With
// co-signers configured (Config.Cosigners), the control nodes make the network's rights into the
// leaves of a Merkle tree once for each version of the network (package signed), have a majority of
// the co-signers sign its root, and give each device its own leaves with their proofs
// (api.NetMap.Signed). Devices compare them with their map's rights and use nothing of them yet;
// the co-signers sign what is proposed, unchecked.
//
// The leaves' salts come from a key both control nodes share (settingRightsSaltKey), so that they
// make the same tree of the same rights, and the store gives the same rights the same count
// (Store.RightsCount): two control nodes never propose two different rights with one count.

// settingRightsSaltKey is the setting that holds the key the leaves' salts are derived from.
const settingRightsSaltKey = "rights_salt_key"

// signedState is the network's rights as last made into leaves and signed.
type signedState struct {
	mu      sync.Mutex
	version int64
	leaves  map[string]signed.Leaf // by leafID
	tree    *signed.Tree
	signed  *signed.Signed // nil: not signed by a majority
	note    string         // why the last rights were not signed, as last logged
	// base is the last rights a majority signed, with their leaves, for a co-signer that is behind
	// (cosign.Proposal.Base).
	base *cosign.Base
	// tried is when the co-signers were last asked to sign.
	tried time.Time
	// fresh is the co-signers' freshness of the rights of statement freshFor, asked for every
	// cosign.FreshEvery (fresh.go, 0.72).
	fresh    []signed.Fresh
	freshFor signed.Statement
	freshAt  time.Time
	// freshBy is when each co-signer (by key) last signed freshness, and of which rights.
	freshBy map[string]freshOf
}

// freshOf is when a co-signer last signed freshness, and of which rights.
type freshOf struct {
	at     time.Time
	rights uint64
}

// leafIDs: a device by key, a rule by its form, a route by name.
func deviceLeafID(key string) string  { return "device " + key }
func sessionLeafID(key string) string { return "session " + key }
func postureLeafID(key string) string { return "posture " + key }

func ruleLeafID(r api.RightsRule) string {
	b, _ := json.Marshal(r)
	return "rule " + string(b)
}

func routeLeafID(r api.RightsRoute) string { return "route " + r.Name + " " + r.Gateway }
func nodeLeafID(key string) string         { return "cosigner " + key }

// networkName is the network's name in its signed rights (and its co-signers' --network).
func (s *Server) networkName() string {
	if s.cfg.RecordDomain != "" {
		return s.cfg.RecordDomain
	}
	return s.cfg.Space.Prefix.String()
}

// rightsSaltKey returns the key the leaves' salts come from, made by the first control node that
// needs it.
func (s *Server) rightsSaltKey(ctx context.Context) ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	v, err := s.cfg.Store.KeepSetting(ctx, settingRightsSaltKey, base64.StdEncoding.EncodeToString(k))
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(v)
}

// signedRights makes the network's rights at version into leaves and has them signed, unless that
// is done; it returns the state, locked (the caller unlocks it).
func (s *Server) signedRights(ctx context.Context, version int64) (*signedState, error) {
	st := &s.signedSt
	st.mu.Lock()
	// The same version's rights are made once, and asked to be signed again, at most every 10 s,
	// while a majority has not signed them (a co-signer that was down is back).
	if st.tree != nil && st.version == version && (st.signed != nil || time.Since(st.tried) < 10*time.Second) {
		return st, nil
	}
	st.tried = time.Now()
	if st.tree == nil || st.version != version {
		if err := s.makeLeaves(ctx, st); err != nil {
			st.mu.Unlock()
			return nil, err
		}
	}
	st.version = version
	root := st.tree.Root()
	if st.signed != nil && st.signed.Statement.Root == root {
		return st, nil // the same rights as before: already signed
	}
	st.signed = nil
	count, err := s.cfg.Store.RightsCount(ctx, root[:])
	if err != nil {
		st.mu.Unlock()
		return nil, err
	}
	stmt := signed.Statement{Network: s.networkName(), Count: count, Root: root}
	leaves := make([]signed.Leaf, 0, len(st.leaves))
	for _, l := range st.leaves {
		leaves = append(leaves, l)
	}
	var changes []api.SignedChange
	var sessions []api.SessionProof
	if kept, err := s.cfg.Store.SignedChanges(ctx, time.Now().Add(-cosign.ChangesKept)); err == nil {
		for _, b := range kept {
			var k api.Kept
			switch {
			case json.Unmarshal(b, &k) != nil:
			case k.Change != nil:
				changes = append(changes, *k.Change)
			case k.Session != nil:
				sessions = append(sessions, *k.Session)
			}
		}
	} else {
		s.cfg.Logf("signed rights: the signed changes: %v", err)
	}
	sctx, cancel := context.WithTimeout(ctx, cosign.Timeout)
	answers, errs := cosign.Collect(sctx, &http.Client{}, s.cfg.Cosigners, cosign.Proposal{Statement: stmt, Leaves: leaves, Changes: changes, Sessions: sessions, Base: st.base})
	cancel()
	var sigs []signed.Signature
	for _, a := range answers {
		sigs = append(sigs, a.Signature)
	}
	if len(answers) > 0 && len(answers[0].Changes) > 0 {
		var what []string
		for _, c := range answers[0].Changes {
			if c.SignedBy != "" {
				what = append(what, c.What+" (signed by "+c.SignedBy+")")
			} else {
				what = append(what, c.What+" (needs "+c.Needs+")")
			}
		}
		s.cfg.Logf("signed rights: rights %d: %s", count, strings.Join(what, "; "))
	}
	out := signed.Signed{Statement: stmt, Signatures: sigs}
	note := ""
	if err := signed.Verify(out, s.networkName(), s.cfg.CosignerKeys, nil); err != nil {
		note = fmt.Sprintf("rights %d not signed: %v", count, err)
		if len(errs) > 0 {
			note += " (" + errors.Join(errs...).Error() + ")"
		}
		note = strings.ReplaceAll(note, "\n", "; ")
	} else {
		st.signed = &out
		st.base = &cosign.Base{Signed: out, Leaves: leaves}
		if len(errs) > 0 {
			note = fmt.Sprintf("rights signed by %d of %d co-signers (%s)", len(sigs), len(s.cfg.Cosigners),
				strings.ReplaceAll(errors.Join(errs...).Error(), "\n", "; "))
		}
	}
	if note != st.note {
		if note == "" {
			s.cfg.Logf("signed rights: rights %d signed by every co-signer", count)
		} else {
			s.cfg.Logf("signed rights: %s", note)
		}
		st.note = note
	}
	return st, nil
}

// makeLeaves makes every right of the network into a leaf (st locked).
func (s *Server) makeLeaves(ctx context.Context, st *signedState) error {
	key, err := s.rightsSaltKey(ctx)
	if err != nil {
		return err
	}
	peers, err := s.cfg.Store.Peers(ctx)
	if err != nil {
		return err
	}
	for i := range peers {
		peers[i] = withIsolation(peers[i])
	}
	policies, err := s.cfg.Store.Policies(ctx)
	if err != nil {
		return err
	}
	var ps *postureState
	if needsPosture(policies) {
		if ps, err = loadPosture(ctx, s.cfg.Store, time.Now()); err != nil {
			return err
		}
	}
	routes, err := s.cfg.Store.Routes(ctx)
	if err != nil {
		return err
	}
	routes = usableRoutes(routes, peers, s.cfg.NoGateways)
	leaves := map[string]signed.Leaf{}
	add := func(id, kind string, v any) error {
		l, err := signed.KeyedLeaf(key, kind, v)
		leaves[id] = l
		return err
	}
	checks := ruleChecks(policies)
	via, err := s.plainVias(ctx, peers)
	if err != nil {
		return err
	}
	for _, p := range peers {
		k := p.PublicKey.String()
		if err := add(deviceLeafID(k), signed.KindDevice, deviceLeaf(p, via[p.ID])); err != nil {
			return err
		}
		if pl := p.Person; pl.Active && pl.Approved {
			if err := add(sessionLeafID(k), signed.KindSession, api.SessionLeaf{Device: k, Person: p.User, Groups: pl.Groups}); err != nil {
				return err
			}
		}
		if passes := rightsDevice(p, checks, ps, false).Passes; len(passes) > 0 {
			if err := add(postureLeafID(k), signed.KindPosture, api.PostureLeaf{Device: k, Passes: passes}); err != nil {
				return err
			}
		}
	}
	for _, pol := range policies {
		r := rightsRule(pol)
		if err := add(ruleLeafID(r), signed.KindRule, r); err != nil {
			return err
		}
	}
	tokens, err := s.cfg.Store.ActiveTokens(ctx, time.Now())
	if err != nil {
		return err
	}
	for _, t := range tokens {
		if t.Authority != "" {
			continue // an authority's: its devices are its to admit (linked networks)
		}
		k := t.PublicKey.String()
		if err := add("invitation "+k, signed.KindInvite, api.InvitationLeaf{Key: k, Groups: t.Groups, Approve: t.Approve,
			Admin: t.Admin, Expires: t.ExpiresAt.Unix()}); err != nil {
			return err
		}
	}
	if err := add("roles", signed.KindRoles, s.rolesLeaf()); err != nil {
		return err
	}
	if err := add("network", signed.KindNetwork, api.NetworkLeaf{Enforce: s.cfg.EnforceSigned, FreshMinutes: s.cfg.FreshMinutes}); err != nil {
		return err
	}
	for _, n := range s.cfg.CosignerNodes {
		if err := add(nodeLeafID(n.Key), signed.KindNode, n); err != nil {
			return err
		}
	}
	records, err := s.cfg.Store.DNSRecords(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if err := add("name "+rec.Name, signed.KindName, nameLeaf(rec)); err != nil {
			return err
		}
	}
	zones, err := s.cfg.Store.DNSForwards(ctx)
	if err != nil {
		return err
	}
	for _, z := range zones {
		if err := add("zone "+z.Zone, signed.KindZone, zoneLeaf(z)); err != nil {
			return err
		}
	}
	people, err := s.personLeaves(ctx)
	if err != nil {
		return err
	}
	for sub, x := range people {
		if err := add("person "+sub, signed.KindPerson, *x); err != nil {
			return err
		}
	}
	gateways := routeGateways(routes, peers)
	for _, rt := range routes {
		if gw, ok := gateways[rt.Name]; ok {
			r := rightsRoute(rt, gw)
			if err := add(routeLeafID(r), signed.KindRoute, r); err != nil {
				return err
			}
		}
	}
	all := make([]signed.Leaf, 0, len(leaves))
	for _, l := range leaves {
		all = append(all, l)
	}
	st.leaves, st.tree = leaves, signed.NewTree(all)
	return nil
}

// addSigned puts the device's part of the signed rights into its map: the leaves nm.Rights was
// decided from, with their proofs. Nothing when there are no co-signers, or the rights are not
// signed.
func (s *Server) addSigned(ctx context.Context, nm *api.NetMap, self store.Peer) error {
	if len(s.cfg.Cosigners) == 0 || nm.Rights == nil {
		return nil
	}
	st, err := s.signedRights(ctx, nm.Version)
	if err != nil {
		return err
	}
	defer st.mu.Unlock()
	if st.signed == nil {
		return nil
	}
	selfKey := self.PublicKey.String()
	ids := []string{"network"}
	for _, n := range s.cfg.CosignerNodes {
		ids = append(ids, nodeLeafID(n.Key))
	}
	for _, k := range append([]string{selfKey}, mapKeys(nm.Rights.Peers)...) {
		ids = append(ids, deviceLeafID(k), sessionLeafID(k), postureLeafID(k))
	}
	for _, r := range nm.Rights.Rules {
		ids = append(ids, ruleLeafID(r))
	}
	for _, r := range nm.Rights.Routes {
		if r.Gateway == "" {
			r.Gateway = selfKey
		}
		ids = append(ids, routeLeafID(r))
	}
	out := &api.SignedRights{Signed: *st.signed, Keys: s.cfg.CosignerKeys}
	if st.freshFor == st.signed.Statement {
		out.Fresh = st.fresh
	}
	for _, id := range ids {
		l, ok := st.leaves[id]
		if !ok {
			continue // none (no session, no posture), or not in the signed rights (changed since)
		}
		proof, _ := st.tree.Prove(l)
		out.Leaves, out.Proofs = append(out.Leaves, l), append(out.Proofs, proof)
	}
	nm.Signed = out
	return nil
}

// nameLeaf and zoneLeaf are a DNS record and a forwarded zone as the signed rights have them.
func nameLeaf(r store.DNSRecord) api.NameLeaf {
	return api.NameLeaf{Name: r.Name, Address: r.Address.String()}
}

func zoneLeaf(f store.DNSForward) api.ZoneLeaf {
	z := api.ZoneLeaf{Zone: f.Zone}
	for _, a := range f.Servers {
		z.Servers = append(z.Servers, a.String())
	}
	return z
}

// rolesLeaf is the network's role groups, as the control nodes name them.
func (s *Server) rolesLeaf() api.RolesLeaf {
	r := api.RolesLeaf{AdminDevices: s.adminGroups(), OperatorDevices: s.operatorGroups(), AdminPeople: s.personAdminGroups(),
		OperatorPeople: []string{"operators"}}
	if s.cfg.OIDC != nil && len(s.cfg.OIDC.OperatorGroups) > 0 {
		r.OperatorPeople = s.cfg.OIDC.OperatorGroups
	}
	for _, l := range [][]string{r.AdminDevices, r.OperatorDevices, r.AdminPeople, r.OperatorPeople} {
		slices.Sort(l)
	}
	return r
}

// personLeaves are every person's leaves: their SSH keys, and the control nodes' own identity
// provider's people with their e-mail, groups and passkeys.
func (s *Server) personLeaves(ctx context.Context) (map[string]*api.PersonLeaf, error) {
	keys, err := s.cfg.Store.PersonKeys(ctx)
	if err != nil {
		return nil, err
	}
	people := map[string]*api.PersonLeaf{}
	person := func(sub string) *api.PersonLeaf {
		if people[sub] == nil {
			people[sub] = &api.PersonLeaf{Subject: sub}
		}
		return people[sub]
	}
	for _, k := range keys {
		x := person(k.Subject)
		x.Keys = append(x.Keys, k.Key)
	}
	if s.id != nil {
		ids, err := s.cfg.Store.IDPeople(ctx)
		if err != nil {
			return nil, err
		}
		for _, ip := range ids {
			x := person(ip.ID)
			x.Email, x.Groups, x.Disabled = ip.Email, slices.Sorted(slices.Values(ip.Groups)), ip.Disabled
			pks, err := s.cfg.Store.IDPasskeys(ctx, ip.ID)
			if err != nil {
				return nil, err
			}
			for _, pk := range pks {
				if k, ok := passkeyKey(pk, s.cfg.ID.Name); ok {
					x.Passkeys = append(x.Passkeys, k)
				}
			}
			slices.SortFunc(x.Passkeys, func(a, b api.PasskeyKey) int { return strings.Compare(a.ID, b.ID) })
		}
	}
	for _, x := range people {
		slices.Sort(x.Keys)
	}
	return people, nil
}

// personLeaf is one person's leaf as it is now (an empty one with only the subject: none).
func (s *Server) personLeaf(ctx context.Context, sub string) (api.PersonLeaf, error) {
	people, err := s.personLeaves(ctx)
	if err != nil {
		return api.PersonLeaf{}, err
	}
	if x := people[sub]; x != nil {
		return *x, nil
	}
	return api.PersonLeaf{Subject: sub}, nil
}

// personLeafOp is the op that makes a person's leaf x (removed when nothing is left of it).
func personLeafOp(x api.PersonLeaf) api.ChangeOp {
	if x.Email == "" && len(x.Keys) == 0 && len(x.Passkeys) == 0 {
		return api.NewChangeOp(api.ChangeRemove, signed.KindPerson, api.PersonLeaf{Subject: x.Subject})
	}
	return api.NewChangeOp(api.ChangeSet, signed.KindPerson, x)
}

// keepProof keeps a sign-in's proof for the co-signers (entoid.Config.KeepProof): kept before the
// session it proves opens, as a signed change is before it is made.
func (s *Server) keepProof(ctx context.Context, p api.SessionProof) {
	if len(s.cfg.Cosigners) == 0 {
		return
	}
	b, _ := json.Marshal(api.Kept{Session: &p})
	if err := s.cfg.Store.AddSignedChange(ctx, time.Now(), b); err != nil {
		s.cfg.Logf("a sign-in's proof for the co-signers: %v", err)
	}
}

// signInParams are what a sign-in at the control nodes' own identity provider names, so that a
// passkey's assertion commits to the device (entoid.Config.Network): its key and a nonce.
func (s *Server) signInParams(self store.Peer) url.Values {
	if s.id == nil || len(s.cfg.Cosigners) == 0 {
		return nil
	}
	return url.Values{"ento_device": {self.PublicKey.String()}, "ento_nonce": {uiRandom()}}
}

// passkeyKey is a passkey as the signed rights have it: its credential ID, its public key and the
// identity provider it signs for.
func passkeyKey(pk store.IDPasskey, rpID string) (api.PasskeyKey, bool) {
	var rec struct {
		Credential struct {
			PublicKey []byte `json:"publicKey"`
		} `json:"credential"`
	}
	if json.Unmarshal(pk.Credential, &rec) != nil || len(rec.Credential.PublicKey) == 0 {
		return api.PasskeyKey{}, false
	}
	return api.PasskeyKey{ID: base64.RawURLEncoding.EncodeToString(pk.CredentialID),
		Key: base64.RawURLEncoding.EncodeToString(rec.Credential.PublicKey), RPID: rpID}, true
}

// deviceLeaf is a device's leaf of the signed rights: what an administrator gives it.
func deviceLeaf(p store.Peer, via string) api.DeviceLeaf {
	return api.DeviceLeaf{Key: p.PublicKey.String(), Address: p.Address.String(), Groups: p.Machine.Groups,
		Approved: p.Machine.Approved, Suspended: p.Suspended, Invitation: p.Invitation, Via: via}
}

// plainVias are the plain WireGuard peers' gateways' keys, by the plain peer's ID.
func (s *Server) plainVias(ctx context.Context, peers []store.Peer) (map[int64]string, error) {
	plain, err := s.cfg.Store.PlainPeers(ctx)
	if err != nil {
		return nil, err
	}
	keys := make(map[int64]string, len(peers))
	for _, p := range peers {
		keys[p.ID] = p.PublicKey.String()
	}
	out := map[int64]string{}
	for id, pp := range plain {
		if k, ok := keys[pp.Gateway]; ok {
			out[id] = k
		} else {
			out[id] = "none" // its gateway is gone
		}
	}
	return out, nil
}

// plainVia is a device's gateway's key if it is a plain WireGuard peer ("" if it is not).
func (s *Server) plainVia(ctx context.Context, p store.Peer) string {
	peers, err := s.cfg.Store.Peers(ctx)
	if err != nil {
		return ""
	}
	via, err := s.plainVias(ctx, peers)
	if err != nil {
		return ""
	}
	return via[p.ID]
}

// The ops of changes of rights a person signs (changes.go): a rule, a device, a route, a person's
// keys set or removed.
func ruleOp(op string, pol store.Policy) api.ChangeOp {
	return api.NewChangeOp(op, signed.KindRule, rightsRule(pol))
}

func (s *Server) deviceOp(ctx context.Context, p store.Peer) api.ChangeOp {
	return api.NewChangeOp(api.ChangeSet, signed.KindDevice, deviceLeaf(p, s.plainVia(ctx, p)))
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// freshEvery is how often the co-signers sign freshness: cosign.FreshEvery, or ENTO_FRESH_EVERY
// (tests).
func freshEvery() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("ENTO_FRESH_EVERY")); err == nil && d > 0 {
		return d
	}
	return cosign.FreshEvery
}

// freshLoop has the co-signers sign the freshness of the newest signed rights (constitution 8.6,
// 0.72): when they change, and every cosign.FreshEvery; maps carry it to the devices.
func (s *Server) freshLoop(ctx context.Context) {
	every := freshEvery()
	t := time.NewTicker(min(15*time.Second, every/2))
	defer t.Stop()
	note := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st := &s.signedSt
		st.mu.Lock()
		var sg *signed.Signed
		if st.signed != nil && (st.freshFor != st.signed.Statement || time.Since(st.freshAt) >= every) {
			c := *st.signed
			sg = &c
		}
		st.mu.Unlock()
		if sg == nil {
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, cosign.Timeout)
		fresh, errs := cosign.CollectFresh(fctx, &http.Client{}, s.cfg.Cosigners, *sg)
		cancel()
		st.mu.Lock()
		for _, f := range fresh {
			if slices.Contains(s.cfg.CosignerKeys, f.Key) && !signed.FreshSince(sg.Statement, []signed.Fresh{f}, []string{f.Key}).IsZero() {
				if st.freshBy == nil {
					st.freshBy = map[string]freshOf{}
				}
				st.freshBy[f.Key] = freshOf{time.Unix(f.Time, 0), sg.Statement.Count}
			}
		}
		st.mu.Unlock()
		n := ""
		if since := signed.FreshSince(sg.Statement, fresh, s.cfg.CosignerKeys); since.IsZero() {
			n = fmt.Sprintf("rights %d: freshness not signed by a majority", sg.Statement.Count)
			if len(errs) > 0 {
				n += " (" + strings.ReplaceAll(errors.Join(errs...).Error(), "\n", "; ") + ")"
			}
		} else {
			st.mu.Lock()
			if st.signed != nil && st.signed.Statement == sg.Statement {
				st.fresh, st.freshFor, st.freshAt = fresh, sg.Statement, time.Now()
			}
			st.mu.Unlock()
		}
		if n != note {
			if n == "" {
				s.cfg.Logf("signed rights: freshness signed by a majority again")
			} else {
				s.cfg.Logf("signed rights: %s", n)
			}
			note = n
		}
	}
}

// cosignerInfo is the network's co-signers as administrators see them (0.72.1): by address (those
// that are not nodes after), with when each last signed freshness for this control node.
func (s *Server) cosignerInfo() []api.CosignerInfo {
	nodes := map[string]api.CosignerNode{}
	for _, n := range s.cfg.CosignerNodes {
		nodes[n.Key] = n
	}
	st := &s.signedSt
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []api.CosignerInfo
	for _, k := range s.cfg.CosignerKeys {
		n := nodes[k]
		c := api.CosignerInfo{Key: k, WireGuard: n.WireGuard, Address: n.Address, Endpoint: n.Endpoint}
		if f, ok := st.freshBy[k]; ok {
			c.Fresh, c.Rights = f.at.UTC().Format(time.RFC3339), f.rights
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b api.CosignerInfo) int {
		switch {
		case a.Address == b.Address:
			return 0
		case a.Address == "":
			return 1
		case b.Address == "":
			return -1
		}
		x, _ := netip.ParseAddr(a.Address)
		y, _ := netip.ParseAddr(b.Address)
		return x.Compare(y)
	})
	return out
}
