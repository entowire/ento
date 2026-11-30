package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
	"entowire.com/ento/internal/signed"
)

// Freshness of the signed rights (0.72; constitution 8.6). The control nodes deliver signed
// rights, and with them the co-signers' signatures that these are still the newest they signed
// (signed.Fresh). A device keeps a tunnel to each co-signer, which the signed rights name
// (api.CosignerNode), whatever the plumbing says. When a majority's freshness of the rights it
// holds is older than its network's interval (api.NetworkLeaf.FreshMinutes), it asks the co-signers
// themselves, through those tunnels, for its part of the newest rights a majority signed: newer
// ones are taken at once where the device enforces signed rights (what they remove is gone; what
// they add comes with the next map, which brings the plumbing), and the same ones count as fresh
// again. Stale rights stay in use, and the device says so, in its log and at its check-ins.

// signedSeen is what the device keeps of the last signed rights it verified (a.mu).
type signedSeen struct {
	statement signed.Statement
	keys      []string
	nodes     []api.CosignerNode
	interval  time.Duration
	freshAt   time.Time // until when a majority said they were the newest (zero: never)
	verified  time.Time // when the device verified them
}

// noteSigned keeps what the device takes from signed rights it verified: the co-signers as nodes,
// the network's interval and their freshness (a.mu not held).
func (a *runner) noteSigned(sr *api.SignedRights, net api.NetworkLeaf) {
	st := sr.Signed.Statement
	nodes := rights.Nodes(sr)
	interval := time.Duration(net.FreshMinutes) * time.Minute
	if interval <= 0 {
		interval = api.DefaultFreshMinutes * time.Minute
	}
	freshAt := signed.FreshSince(st, sr.Fresh, sr.Keys)
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.seen; s != nil && s.statement == st && s.freshAt.After(freshAt) {
		freshAt = s.freshAt
	}
	a.seen = &signedSeen{statement: st, keys: sr.Keys, nodes: nodes, interval: interval, freshAt: freshAt, verified: time.Now()}
}

// staleNote says how stale the device's signed rights are ("" while fresh, or none seen).
func (a *runner) staleNote() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stale
}

// watchFresh checks the freshness of the device's signed rights every minute, and asks the
// co-signers themselves while it is too old, at most every five checks (ENTO_FRESH_CHECK: the
// time between checks, for tests).
func (a *runner) watchFresh(ctx context.Context) {
	tick := time.Minute
	if d, err := time.ParseDuration(os.Getenv("ENTO_FRESH_CHECK")); err == nil && d > 0 {
		tick = d // tests
	}
	askEvery := 5 * tick
	var asked time.Time
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.mu.Lock()
		s := a.seen
		a.mu.Unlock()
		if s == nil || len(s.nodes) == 0 {
			continue
		}
		since := s.freshAt
		if since.IsZero() {
			since = s.verified
		}
		if time.Since(since) <= s.interval {
			a.setStale("")
			continue
		}
		if time.Since(asked) < askEvery {
			continue
		}
		asked = time.Now()
		a.askCosigners(ctx, s)
	}
}

// setStale keeps how stale the rights are, and logs when that changes.
func (a *runner) setStale(note string) {
	a.mu.Lock()
	was := a.stale
	a.stale = note
	a.mu.Unlock()
	switch {
	case note != "" && note != was:
		a.cfg.Logf("WARNING: %s", note)
	case note == "" && was != "":
		a.cfg.Logf("signed rights fresh again")
	}
}

// askCosigners asks every co-signer, through the device's own tunnels with them, for its part of
// the newest rights a majority signed, and takes what they answer.
func (a *runner) askCosigners(ctx context.Context, s *signedSeen) {
	a.mu.Lock()
	raw := a.raw
	a.mu.Unlock()
	var req api.CosignRightsRequest
	for _, p := range raw.Peers {
		req.Peers = append(req.Peers, p.PublicKey)
	}
	type answer struct {
		sr  api.SignedRights
		err error
	}
	out := make(chan answer, len(s.nodes))
	for _, n := range s.nodes {
		go func() {
			var sr api.SignedRights
			actx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			err := postJSON(actx, a.env.http, fmt.Sprintf("http://%s:%d%s", n.Address, api.CosignPort, api.PathCosignRights), req, &sr)
			if err != nil {
				err = fmt.Errorf("co-signer at %s: %w", n.Address, err)
			}
			out <- answer{sr, err}
		}()
	}
	// The newest statement a majority signed, and every answer's leaves and freshness of it: a
	// co-signer alone can leave a leaf out, not put one in, so their leaves are taken together.
	var newest *api.SignedRights
	byCount := map[signed.Statement][]api.SignedRights{}
	var errs []string
	for range s.nodes {
		r := <-out
		if r.err != nil {
			errs = append(errs, r.err.Error())
			continue
		}
		r.sr.Keys = s.keys // the keys the device keeps, whatever an answer names
		if signed.Verify(r.sr.Signed, s.statement.Network, s.keys, &s.statement) != nil {
			continue
		}
		st := r.sr.Signed.Statement
		byCount[st] = append(byCount[st], r.sr)
		if newest == nil || st.Count > newest.Signed.Statement.Count {
			c := r.sr
			newest = &c
		}
	}
	stale := fmt.Sprintf("signed rights %d: not said to be the newest by a majority of the co-signers within %s", s.statement.Count, s.interval)
	if newest == nil {
		a.setStale(stale + "; no co-signer answered with them (" + strings.Join(errs, "; ") + ")")
		return
	}
	st := newest.Signed.Statement
	answers := byCount[st]
	merged := *newest
	merged.Leaves, merged.Proofs, merged.Fresh = nil, nil, nil
	have := map[signed.Hash]bool{}
	for _, sr := range answers {
		for i, l := range sr.Leaves {
			if i < len(sr.Proofs) && !have[l.Hash()] && signed.Belongs(l, sr.Proofs[i], st.Root) {
				have[l.Hash()] = true
				merged.Leaves, merged.Proofs = append(merged.Leaves, l), append(merged.Proofs, sr.Proofs[i])
			}
		}
		merged.Fresh = append(merged.Fresh, sr.Fresh...)
	}
	if st == s.statement {
		if at := signed.FreshSince(st, merged.Fresh, s.keys); !at.IsZero() {
			a.mu.Lock()
			if a.seen != nil && a.seen.statement == st && at.After(a.seen.freshAt) {
				a.seen.freshAt = at
			}
			a.mu.Unlock()
			a.cfg.Logf("signed rights %d: the co-signers say they are still the newest (the control nodes' word of it was late)", st.Count)
			a.setStale("")
			return
		}
		a.setStale(stale)
		return
	}
	// Newer rights than the control nodes gave: taken where a majority of the co-signers answered
	// with them (one alone could leave a peer out).
	if len(answers) < signed.Majority(len(s.keys)) {
		a.setStale(fmt.Sprintf("%s; a co-signer has rights %d, which too few answered with", stale, st.Count))
		return
	}
	nm := raw
	nm.Signed = &merged
	enforced, ok := a.enforceSigned(nm)
	if !ok {
		a.setStale(stale)
		return
	}
	a.mu.Lock()
	enforcing := a.enforcing
	a.lastSigned = &st
	a.mu.Unlock()
	if !enforcing {
		a.cfg.Logf("WARNING: signed rights %d, newer than the control nodes gave (%d), come from the co-signers: the control nodes are behind", st.Count, s.statement.Count)
		a.setStale(stale)
		return
	}
	if err := a.apply(enforced); err != nil {
		a.cfg.Logf("signed rights %d from the co-signers: %v", st.Count, err)
		return
	}
	a.cfg.Logf("WARNING: signed rights %d from the co-signers themselves, newer than the control nodes gave (%d): taken; what they add comes with the control nodes' next map", st.Count, s.statement.Count)
	a.setStale("")
}

// cosignerPeers are the device's tunnels with the co-signers (a.mu held): direct, never relayed,
// sent nothing until it asks them.
func (a *runner) cosignerPeers(status map[wgtypes.Key]PeerStatus, taken func(PeerConfig) bool) []PeerConfig {
	if a.seen == nil {
		return nil
	}
	var out []PeerConfig
	for _, n := range a.seen.nodes {
		pc, err := peerConfig(n.WireGuard, n.Address, []string{n.Endpoint}, status, true)
		if err != nil || taken(pc) {
			continue
		}
		out = append(out, pc)
	}
	return out
}
