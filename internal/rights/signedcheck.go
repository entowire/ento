package rights

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// CheckSigned checks the device's part of its network's signed rights (nm.Signed, 0.67): a majority
// of the co-signers signed it, it is not older than last (nil: none seen) nor another with its
// count, each leaf belongs to the signed root, and the rights its leaves hold are those of
// nm.Rights. It returns where they differ ("" when they agree, or nm has no signed rights) and the
// statement to keep as the newest seen (nil when the signatures do not hold). The device is the one
// at its map's address (nm.Self.Address): its key may be changing (a hardware key's daily change).
func CheckSigned(nm api.NetMap, last *signed.Statement) (string, *signed.Statement) {
	sr := nm.Signed
	if sr == nil || nm.Rights == nil {
		return "", nil
	}
	st := sr.Signed.Statement
	if err := signed.Verify(sr.Signed, st.Network, sr.Keys, last); err != nil {
		return "signed rights: " + err.Error(), nil
	}
	if len(sr.Leaves) != len(sr.Proofs) {
		return fmt.Sprintf("signed rights %d: %d leaves, %d proofs", st.Count, len(sr.Leaves), len(sr.Proofs)), &st
	}
	var diffs []string
	got := api.MapRights{Peers: map[string]api.RightsDevice{}}
	devices := map[string]api.DeviceLeaf{}
	sessions := map[string]*api.SessionLeaf{}
	postures := map[string]*api.PostureLeaf{}
	for i, l := range sr.Leaves {
		if !signed.Belongs(l, sr.Proofs[i], st.Root) {
			diffs = append(diffs, fmt.Sprintf("a %s leaf that is not in the signed rights", l.Kind))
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
		default:
			err = fmt.Errorf("unknown kind %q", l.Kind)
		}
		if err != nil {
			diffs = append(diffs, "an unreadable leaf: "+err.Error())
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
	self := false
	for k, d := range devices {
		if k == selfKey {
			got.Self, self = Compose(d, sessions[k], postures[k], true), true
		} else {
			got.Peers[k] = Compose(d, sessions[k], postures[k], false)
		}
	}
	want := nm.Rights
	if !self {
		diffs = append(diffs, "this device: not signed")
	} else if !sameJSON(got.Self, want.Self) {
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
	return d, &st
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
