package rights

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"entowire.com/ento/internal/api"
)

// The device's own decision (0.65): from what its map says the rules decided from (api.MapRights),
// the device decides its peers' rights itself, with the same code as the control nodes, and says
// where it differs. It changes nothing: once the co-signers sign the rights (constitution 8.3), the
// device's own decision is the one it applies.

// RulesOf is the rules of a map's rights.
func RulesOf(in []api.RightsRule) []Rule {
	out := make([]Rule, len(in))
	for i, r := range in {
		out[i] = Rule{Source: r.Source, Destination: r.Destination, Posture: r.Posture, OneWay: r.OneWay, Ports: r.Ports}
	}
	return out
}

// passed is the posture checks each device passes, by the IDs Check gives them.
type passed map[int64][]string

func (p passed) Passes(id int64, checks []string) bool {
	for _, c := range checks {
		if !slices.Contains(p[id], c) {
			return false
		}
	}
	return true
}

// Check decides nm's peers' rights from nm.Rights and says where that differs from nm ("" when it
// agrees, or nm has no rights): what each peer may open on the device (Peer.Accept) and, while a
// person is signed in on it, what its machine layer alone may open on each peer (Peer.Machine).
func Check(nm api.NetMap) string {
	r := nm.Rights
	if r == nil {
		return ""
	}
	rules := RulesOf(r.Rules)
	ps := passed{0: r.Self.Passes}
	self := Device{ID: 0, Groups: r.Self.Groups, PersonOn: r.Self.PersonOn}
	machine := Device{ID: 0, Groups: r.Self.MachineGroups}
	var diffs []string
	for i, p := range nm.Peers {
		d, ok := r.Peers[p.PublicKey]
		if !ok {
			diffs = append(diffs, p.Hostname+": no rights")
			continue
		}
		id := int64(i + 1)
		ps[id] = d.Passes
		peer := Device{ID: id, Groups: d.Groups, PersonOn: d.PersonOn}
		if got := Accept(self, peer, rules, ps); !slices.Equal(got, p.Accept) {
			diffs = append(diffs, fmt.Sprintf("%s: accept %s, the map %s", p.Hostname, list(got), list(p.Accept)))
		}
		if nm.Self.PersonActive {
			var got []string
			if r.Self.MachineApproved && Allowed(machine, peer, rules, ps) {
				got = Accept(peer, machine, rules, ps)
			}
			if !slices.Equal(got, p.Machine) {
				diffs = append(diffs, fmt.Sprintf("%s: machine %s, the map %s", p.Hostname, list(got), list(p.Machine)))
			}
		}
	}
	sort.Strings(diffs)
	return strings.Join(diffs, "; ")
}

func list(ports []string) string {
	if len(ports) == 0 {
		return "nothing"
	}
	return strings.Join(ports, ",")
}
