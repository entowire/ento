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
// agrees, or nm has no rights): what each peer may open on the device (Peer.Accept), the routes and
// exits each gateway offers it (Peer.Routes, Peer.Exits), and, as a gateway, the networks it serves
// (Self.Routes, Self.Exit) and what each peer may open in them (Peer.RouteAccept); while a person is
// signed in on it, what its machine layer alone may open and use (Peer.Machine, Peer.RouteMachine,
// ExitOffer.Machine); and that every peer is in the map for a reason. Plain WireGuard peers and the
// peers a gateway of theirs carries are left out of that last one.
func Check(nm api.NetMap) string {
	r := nm.Rights
	if r == nil {
		return ""
	}
	rules := RulesOf(r.Rules)
	ps := passed{0: r.Self.Passes}
	self := Device{ID: 0, Groups: r.Self.Groups, PersonOn: r.Self.PersonOn}
	machine := Device{ID: 0, Groups: r.Self.MachineGroups}
	machineOn := nm.Self.PersonActive && r.Self.MachineApproved
	var diffs []string
	differ := func(host, what string, got, want []string) {
		if !sameSet(got, want) {
			diffs = append(diffs, fmt.Sprintf("%s: %s %s, the map %s", host, what, list(sorted(got)), list(sorted(want))))
		}
	}
	// The networks the device serves as a gateway.
	var served, servedWant []string
	exit := false
	for _, rt := range r.Routes {
		if rt.Gateway != "" {
			continue
		}
		if rt.Exit {
			exit = true
		} else {
			served = append(served, rt.Networks...)
		}
	}
	servedWant = nm.Self.Routes
	differ("this device", "serves", served, servedWant)
	if exit != nm.Self.Exit {
		diffs = append(diffs, fmt.Sprintf("this device: exit %v, the map %v", exit, nm.Self.Exit))
	}
	carried := map[string]bool{} // gateways of the plain peers in the map
	for _, p := range nm.Peers {
		if p.Via != "" {
			carried[p.Via] = true
		}
	}
	for i, p := range nm.Peers {
		d, ok := r.Peers[p.PublicKey]
		if !ok {
			diffs = append(diffs, p.Hostname+": no rights")
			continue
		}
		id := int64(i + 1)
		ps[id] = d.Passes
		peer := Device{ID: id, Groups: d.Groups, PersonOn: d.PersonOn}
		differ(p.Hostname, "accept", Accept(self, peer, rules, ps), p.Accept)
		if nm.Self.PersonActive {
			var got []string
			if r.Self.MachineApproved && Allowed(machine, peer, rules, ps) {
				got = Accept(peer, machine, rules, ps)
			}
			differ(p.Hostname, "machine", got, p.Machine)
		}
		var routes, exits, routeAccept, routeMachine, exitsWant, routeAcceptWant, routeMachineWant []string
		for _, rt := range r.Routes {
			switch rt.Gateway {
			case p.PublicKey: // a route through this peer
				if _, ok := RouteAccess(self, rt.Name, rules, ps); !ok {
					continue
				}
				_, byMachine := RouteAccess(machine, rt.Name, rules, ps)
				byMachine = byMachine && machineOn
				if rt.Exit {
					exits = append(exits, fmt.Sprintf("%s default=%v machine=%v", rt.Name, rt.Default, byMachine))
					continue
				}
				routes = append(routes, rt.Networks...)
				if byMachine {
					ports, _ := RouteAccess(machine, rt.Name, rules, ps)
					for _, n := range rt.Networks {
						routeMachine = append(routeMachine, n+" "+list(ports))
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
					routeAccept = append(routeAccept, n+" "+list(ports))
				}
			}
		}
		for _, e := range p.Exits {
			exitsWant = append(exitsWant, fmt.Sprintf("%s default=%v machine=%v", e.Route, e.Default, e.Machine))
		}
		for _, rr := range p.RouteAccept {
			routeAcceptWant = append(routeAcceptWant, rr.Network+" "+list(rr.Ports))
		}
		for _, rr := range p.RouteMachine {
			routeMachineWant = append(routeMachineWant, rr.Network+" "+list(rr.Ports))
		}
		differ(p.Hostname, "routes", routes, p.Routes)
		differ(p.Hostname, "exits", exits, exitsWant)
		differ(p.Hostname, "route accept", routeAccept, routeAcceptWant)
		if nm.Self.PersonActive {
			differ(p.Hostname, "route machine", routeMachine, routeMachineWant)
		}
		// Why the peer is in the map at all.
		why := Allowed(self, peer, rules, ps) || len(routes) > 0 || len(exits) > 0 || len(routeAccept) > 0 ||
			p.Via != "" || carried[p.PublicKey] || len(nm.Self.Plain) > 0
		if !why {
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
