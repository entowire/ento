package rights

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// SignedRights verifies the device's part of its network's signed rights (nm.Signed): a majority
// of the co-signers signed it, not older than last (nil: none seen) nor another with its count, and
// each leaf belongs to the signed root. It returns the rights its leaves hold (the device itself is
// the one at its map's address, as its key may be changing: a hardware key's daily change), the
// network's settings among them, the statement to keep as the newest seen, and what is wrong with
// any leaf. err: the signatures do not hold, nothing of it counts.
func SignedRights(nm api.NetMap, last *signed.Statement) (got api.MapRights, net api.NetworkLeaf, st *signed.Statement, problems []string, err error) {
	sr := nm.Signed
	if sr == nil {
		return got, net, nil, nil, errors.New("no signed rights")
	}
	stmt := sr.Signed.Statement
	if err := signed.Verify(sr.Signed, stmt.Network, sr.Keys, last); err != nil {
		return got, net, nil, nil, err
	}
	st = &stmt
	if len(sr.Leaves) != len(sr.Proofs) {
		return got, net, st, []string{fmt.Sprintf("%d leaves, %d proofs", len(sr.Leaves), len(sr.Proofs))}, nil
	}
	got = api.MapRights{Peers: map[string]api.RightsDevice{}}
	devices := map[string]api.DeviceLeaf{}
	sessions := map[string]*api.SessionLeaf{}
	postures := map[string]*api.PostureLeaf{}
	for i, l := range sr.Leaves {
		if !signed.Belongs(l, sr.Proofs[i], stmt.Root) {
			problems = append(problems, fmt.Sprintf("a %s leaf that is not in the signed rights", l.Kind))
			continue
		}
		var err error
		switch l.Kind {
		case signed.KindDevice:
			var d api.DeviceLeaf
			if err = json.Unmarshal(l.Body, &d); err == nil {
				devices[d.Key] = d
			}
		case signed.KindSession:
			var x api.SessionLeaf
			if err = json.Unmarshal(l.Body, &x); err == nil {
				sessions[x.Device] = &x
			}
		case signed.KindPosture:
			var x api.PostureLeaf
			if err = json.Unmarshal(l.Body, &x); err == nil {
				postures[x.Device] = &x
			}
		case signed.KindRule:
			var r api.RightsRule
			if err = json.Unmarshal(l.Body, &r); err == nil {
				got.Rules = append(got.Rules, r)
			}
		case signed.KindRoute:
			var r api.RightsRoute
			if err = json.Unmarshal(l.Body, &r); err == nil {
				got.Routes = append(got.Routes, r)
			}
		case signed.KindNetwork:
			err = json.Unmarshal(l.Body, &net)
		default:
			err = fmt.Errorf("unknown kind %q", l.Kind)
		}
		if err != nil {
			problems = append(problems, "an unreadable leaf: "+err.Error())
		}
	}
	selfKey := ""
	for k, d := range devices {
		if d.Address == nm.Self.Address {
			selfKey = k
		}
	}
	for i := range got.Routes {
		if got.Routes[i].Gateway == selfKey {
			got.Routes[i].Gateway = ""
		}
	}
	if selfKey == "" {
		problems = append(problems, "this device: not signed")
	}
	for k, d := range devices {
		if k == selfKey {
			got.Self = Compose(d, sessions[k], postures[k], true)
		} else {
			got.Peers[k] = Compose(d, sessions[k], postures[k], false)
		}
	}
	return got, net, st, problems, nil
}

// CheckSigned checks the device's part of its network's signed rights (SignedRights) and that the
// rights its leaves hold are those of nm.Rights. It returns where they differ ("" when they agree,
// or nm has no signed rights) and the statement to keep as the newest seen (nil when the signatures
// do not hold).
func CheckSigned(nm api.NetMap, last *signed.Statement) (string, *signed.Statement) {
	if nm.Signed == nil || nm.Rights == nil {
		return "", nil
	}
	got, _, st, diffs, err := SignedRights(nm, last)
	if err != nil {
		return "signed rights: " + err.Error(), nil
	}
	want := nm.Rights
	if !slices.Contains(diffs, "this device: not signed") && !sameJSON(got.Self, want.Self) {
		diffs = append(diffs, "this device: signed otherwise")
	}
	for k, d := range want.Peers {
		name := k
		for _, p := range nm.Peers {
			if p.PublicKey == k {
				name = p.Hostname
			}
		}
		switch g, ok := got.Peers[k]; {
		case !ok:
			diffs = append(diffs, name+": not signed")
		case !sameJSON(g, d):
			diffs = append(diffs, name+": signed otherwise")
		}
	}
	if !sameSet(jsonAll(got.Rules), jsonAll(want.Rules)) {
		diffs = append(diffs, "the rules: signed otherwise")
	}
	if !sameSet(jsonAll(got.Routes), jsonAll(want.Routes)) {
		diffs = append(diffs, "the routes: signed otherwise")
	}
	sort.Strings(diffs)
	d := strings.Join(diffs, "; ")
	if d != "" {
		d = fmt.Sprintf("signed rights %d: %s", st.Count, d)
	}
	return d, st
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return slices.Equal(x, y)
}

func jsonAll[T any](v []T) []string {
	out := make([]string, len(v))
	for i, x := range v {
		b, _ := json.Marshal(x)
		out[i] = string(b)
	}
	return out
}
