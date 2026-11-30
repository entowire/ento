package rights

import (
	"encoding/json"
	"slices"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// Part picks a device's part of signed rights from all their leaves (constitution 8.4), as a
// co-signer answers a device that asks it directly (8.6, 0.72): the device at address self, its
// session and posture; the network's settings and its co-signers; the rules that name the device
// (or its machine layer alone) or a route it serves, as the control nodes pick them; and of peers
// (the keys of the device's map) those the rights still put in its map (Decide), with their
// sessions, postures and the routes they are gateways of. A peer the rights no longer put there is
// left out, which takes it out of the device's map. ok false: no device has that address.
func Part(leaves []signed.Leaf, self string, peers []string) (part []signed.Leaf, ok bool) {
	type devLeaves struct {
		dev     api.DeviceLeaf
		d       *signed.Leaf
		s, p    *signed.Leaf
		session *api.SessionLeaf
		posture *api.PostureLeaf
	}
	devs := map[string]*devLeaves{}
	of := func(k string) *devLeaves {
		if devs[k] == nil {
			devs[k] = &devLeaves{}
		}
		return devs[k]
	}
	type ruleLeaf struct {
		r api.RightsRule
		l signed.Leaf
	}
	type routeLeaf struct {
		r api.RightsRoute
		l signed.Leaf
	}
	var rules []ruleLeaf
	var routes []routeLeaf
	for i := range leaves {
		l := &leaves[i]
		switch l.Kind {
		case signed.KindDevice:
			var d api.DeviceLeaf
			if json.Unmarshal(l.Body, &d) == nil {
				x := of(d.Key)
				x.dev, x.d = d, l
			}
		case signed.KindSession:
			var s api.SessionLeaf
			if json.Unmarshal(l.Body, &s) == nil {
				x := of(s.Device)
				x.session, x.s = &s, l
			}
		case signed.KindPosture:
			var p api.PostureLeaf
			if json.Unmarshal(l.Body, &p) == nil {
				x := of(p.Device)
				x.posture, x.p = &p, l
			}
		case signed.KindRule:
			var r api.RightsRule
			if json.Unmarshal(l.Body, &r) == nil {
				rules = append(rules, ruleLeaf{r, *l})
			}
		case signed.KindRoute:
			var r api.RightsRoute
			if json.Unmarshal(l.Body, &r) == nil {
				routes = append(routes, routeLeaf{r, *l})
			}
		case signed.KindNetwork, signed.KindNode:
			part = append(part, *l)
		}
	}
	selfKey := ""
	for k, x := range devs {
		if x.d != nil && x.dev.Address == self {
			selfKey = k
		}
	}
	if selfKey == "" {
		return nil, false
	}
	add := func(x *devLeaves) {
		for _, l := range []*signed.Leaf{x.d, x.s, x.p} {
			if l != nil {
				part = append(part, *l)
			}
		}
	}
	me := devs[selfKey]
	add(me)
	r := api.MapRights{Self: Compose(me.dev, me.session, me.posture, true), Peers: map[string]api.RightsDevice{}}
	device := Device{Groups: r.Self.Groups, PersonOn: r.Self.PersonOn}
	machine := Device{Groups: r.Self.MachineGroups}
	served := map[string]bool{}
	for _, rt := range routes {
		if rt.r.Gateway == selfKey {
			served[RoutePrefix+rt.r.Name] = true
		}
	}
	for _, rl := range rules {
		names := func(d Device) bool { return InGroup(d, rl.r.Source) || InGroup(d, rl.r.Destination) }
		if names(device) || names(machine) || served[rl.r.Destination] {
			r.Rules = append(r.Rules, rl.r)
			part = append(part, rl.l)
		}
	}
	nm := api.NetMap{Self: api.Self{PersonActive: r.Self.PersonOn}}
	for k, x := range devs {
		if x.d != nil && x.dev.Via == selfKey {
			nm.Self.Plain = append(nm.Self.Plain, api.PlainPeer{PublicKey: k})
		}
	}
	for _, k := range peers {
		x := devs[k]
		if k == selfKey || x == nil || x.d == nil {
			continue
		}
		r.Peers[k] = Compose(x.dev, x.session, x.posture, false)
		nm.Peers = append(nm.Peers, api.Peer{PublicKey: k, Via: x.dev.Via})
	}
	for _, rt := range routes {
		e := rt.r
		if e.Gateway == selfKey {
			e.Gateway = ""
		} else if _, ok := r.Peers[e.Gateway]; !ok {
			continue
		}
		r.Routes = append(r.Routes, e)
	}
	d := Decide(nm, &r)
	in := map[string]bool{selfKey: true}
	for _, p := range nm.Peers {
		if pd := d.Peers[p.PublicKey]; pd.Known && pd.Why {
			in[p.PublicKey] = true
			add(devs[p.PublicKey])
		}
	}
	for _, rt := range routes {
		if in[rt.r.Gateway] {
			part = append(part, rt.l)
		}
	}
	slices.SortFunc(part, func(a, b signed.Leaf) int {
		ha, hb := a.Hash(), b.Hash()
		return slices.Compare(ha[:], hb[:])
	})
	return part, true
}
