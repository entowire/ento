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

// PeerDecision is what the device decides of one peer of its map: what it may open on the device,
// what the device's machine layer alone may open on it (while a person is signed in), the routes
// and exits it offers, what it may open behind the device as a gateway, and whether anything puts
// it in the map at all.
type PeerDecision struct {
	Known        bool // its rights are known: without them nothing else is decided
	Accept       []string
	Machine      []string
	Routes       []string
	Exits        []api.ExitOffer
	RouteAccept  []api.RouteRule
	RouteMachine []api.RouteRule
	Why          bool // a rule or a route puts it in the map
}

// Decision is the device's own decision of its map's rights, from r: each peer's (by key), and
// the networks it serves as a gateway.
type Decision struct {
	Peers  map[string]PeerDecision
	Served []string
	Exit   bool
}

// Decide decides nm's peers' rights from r, as the control nodes do. Plain WireGuard peers and the
// gateways that carry them, and every peer of a device that carries plain peers, are always in the
// map for a reason (Why).
func Decide(nm api.NetMap, r *api.MapRights) Decision {
	d := Decision{Peers: map[string]PeerDecision{}}
	rules := RulesOf(r.Rules)
	ps := passed{0: r.Self.Passes}
	self := Device{ID: 0, Groups: r.Self.Groups, PersonOn: r.Self.PersonOn}
	machine := Device{ID: 0, Groups: r.Self.MachineGroups}
	personOn := nm.Self.PersonActive
	machineOn := personOn && r.Self.MachineApproved
	for _, rt := range r.Routes {
		if rt.Gateway != "" {
			continue
		}
		if rt.Exit {
			d.Exit = true
		} else {
			d.Served = append(d.Served, rt.Networks...)
		}
	}
	carried := map[string]bool{}
	for _, p := range nm.Peers {
		if p.Via != "" {
			carried[p.Via] = true
		}
	}
	for i, p := range nm.Peers {
		dev, ok := r.Peers[p.PublicKey]
		if !ok {
			d.Peers[p.PublicKey] = PeerDecision{}
			continue
		}
		id := int64(i + 1)
		ps[id] = dev.Passes
		peer := Device{ID: id, Groups: dev.Groups, PersonOn: dev.PersonOn}
		pd := PeerDecision{Known: true, Accept: Accept(self, peer, rules, ps)}
		if personOn && r.Self.MachineApproved && Allowed(machine, peer, rules, ps) {
			pd.Machine = Accept(peer, machine, rules, ps)
		}
		for _, rt := range r.Routes {
			switch rt.Gateway {
			case p.PublicKey: // a route through this peer
				if _, ok := RouteAccess(self, rt.Name, rules, ps); !ok {
					continue
				}
				mports, byMachine := RouteAccess(machine, rt.Name, rules, ps)
				byMachine = byMachine && machineOn
				if rt.Exit {
					pd.Exits = append(pd.Exits, api.ExitOffer{Route: rt.Name, Default: rt.Default, Machine: byMachine})
					continue
				}
				pd.Routes = append(pd.Routes, rt.Networks...)
				if byMachine {
					for _, n := range rt.Networks {
						pd.RouteMachine = append(pd.RouteMachine, api.RouteRule{Network: n, Ports: mports})
					}
				}
			case "": // a route the device serves: what this peer may open in it
				ports, ok := RouteAccess(peer, rt.Name, rules, ps)
				if !ok {
					continue
				}
				nets := rt.Networks
				if rt.Exit {
					nets = []string{"0.0.0.0/0"}
				}
				for _, n := range nets {
					pd.RouteAccept = append(pd.RouteAccept, api.RouteRule{Network: n, Ports: ports})
				}
			}
		}
		pd.Why = Allowed(self, peer, rules, ps) || len(pd.Routes) > 0 || len(pd.Exits) > 0 || len(pd.RouteAccept) > 0 ||
			p.Via != "" || carried[p.PublicKey] || len(nm.Self.Plain) > 0
		d.Peers[p.PublicKey] = pd
	}
	return d
}

// Check decides nm's peers' rights from nm.Rights and says where that differs from nm ("" when it
// agrees, or nm has no rights): what each peer may open on the device (Peer.Accept), the routes and
// exits each gateway offers it (Peer.Routes, Peer.Exits), and, as a gateway, the networks it serves
// (Self.Routes, Self.Exit) and what each peer may open in them (Peer.RouteAccept); while a person is
// signed in on it, what its machine layer alone may open and use (Peer.Machine, Peer.RouteMachine,
// ExitOffer.Machine); and that every peer is in the map for a reason.
func Check(nm api.NetMap) string {
	if nm.Rights == nil {
		return ""
	}
	d := Decide(nm, nm.Rights)
	var diffs []string
	differ := func(host, what string, got, want []string) {
		if !sameSet(got, want) {
			diffs = append(diffs, fmt.Sprintf("%s: %s %s, the map %s", host, what, list(sorted(got)), list(sorted(want))))
		}
	}
	differ("this device", "serves", d.Served, nm.Self.Routes)
	if d.Exit != nm.Self.Exit {
		diffs = append(diffs, fmt.Sprintf("this device: exit %v, the map %v", d.Exit, nm.Self.Exit))
	}
	exits := func(es []api.ExitOffer) []string {
		var out []string
		for _, e := range es {
			out = append(out, fmt.Sprintf("%s default=%v machine=%v", e.Route, e.Default, e.Machine))
		}
		return out
	}
	rules := func(rs []api.RouteRule) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.Network+" "+list(r.Ports))
		}
		return out
	}
	for _, p := range nm.Peers {
		pd := d.Peers[p.PublicKey]
		if !pd.Known {
			diffs = append(diffs, p.Hostname+": no rights")
			continue
		}
		differ(p.Hostname, "accept", pd.Accept, p.Accept)
		if nm.Self.PersonActive {
			differ(p.Hostname, "machine", pd.Machine, p.Machine)
			differ(p.Hostname, "route machine", rules(pd.RouteMachine), rules(p.RouteMachine))
		}
		differ(p.Hostname, "routes", pd.Routes, p.Routes)
		differ(p.Hostname, "exits", exits(pd.Exits), exits(p.Exits))
		differ(p.Hostname, "route accept", rules(pd.RouteAccept), rules(p.RouteAccept))
		if !pd.Why {
			diffs = append(diffs, p.Hostname+": in the map, but no rule or route puts it there")
		}
	}
	sort.Strings(diffs)
	return strings.Join(diffs, "; ")
}

func sorted(a []string) []string {
	a = slices.Clone(a)
	slices.Sort(a)
	return a
}

// sameSet reports whether a and b hold the same strings, whatever their order.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func list(ports []string) string {
	if len(ports) == 0 {
		return "nothing"
	}
	return strings.Join(ports, ",")
}

// Enforce makes nm what the signed rights r allow (constitution 8.3, 0.71): every peer's rights
// are the device's own decision from r, a peer r does not put in the map is left out, the networks
// the device serves are r's, and its person's rights only while r has them signed in on it. The
// control nodes can still leave a peer or a right out (that only takes away); they add nothing.
// A gateway's plain WireGuard peers and the DNS names are the map's still.
func Enforce(nm api.NetMap, r api.MapRights) api.NetMap {
	nm.Self.PersonActive = nm.Self.PersonActive && r.Self.PersonOn
	d := Decide(nm, &r)
	peers := make([]api.Peer, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		pd := d.Peers[p.PublicKey]
		if !pd.Known || !pd.Why {
			continue
		}
		p.Accept, p.Machine, p.Routes, p.Exits = pd.Accept, pd.Machine, pd.Routes, pd.Exits
		p.RouteAccept, p.RouteMachine = pd.RouteAccept, pd.RouteMachine
		peers = append(peers, p)
	}
	nm.Peers = peers
	nm.Self.Routes, nm.Self.Exit = d.Served, d.Exit
	nm.Rights = &r
	return nm
}
