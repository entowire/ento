package api

import (
	"encoding/json"
	"fmt"
	"strings"

	"entowire.com/ento/internal/signed"
)

// DescribeOp is what a change does, for the person who signs it.
func DescribeOp(op ChangeOp) string {
	verb := map[string]string{ChangeSet: "set", ChangeRemove: "remove"}[op.Op]
	if verb == "" {
		verb = op.Op
	}
	switch op.Kind {
	case signed.KindRule:
		var r RightsRule
		if json.Unmarshal(op.Body, &r) == nil {
			ports := "all"
			if len(r.Ports) > 0 {
				ports = strings.Join(r.Ports, ",")
			}
			verb = map[string]string{ChangeSet: "add", ChangeRemove: "remove"}[op.Op]
			s := fmt.Sprintf("%s rule %s -> %s %s", verb, r.Source, r.Destination, ports)
			if len(r.Posture) > 0 {
				s += " posture " + strings.Join(r.Posture, ",")
			}
			return s
		}
	case signed.KindDevice:
		var d DeviceLeaf
		if json.Unmarshal(op.Body, &d) == nil {
			return fmt.Sprintf("%s device %s (%s): groups %s, approved %v, suspended %v", verb, d.Address, shortKeyOf(d.Key),
				strings.Join(d.Groups, ","), d.Approved, d.Suspended)
		}
	case signed.KindRoute:
		var r RightsRoute
		if json.Unmarshal(op.Body, &r) == nil {
			if op.Op == ChangeRemove {
				return "remove route " + r.Name
			}
			what := strings.Join(r.Networks, ",")
			if r.Exit {
				what = "exit"
			}
			return fmt.Sprintf("set route %s: %s", r.Name, what)
		}
	case signed.KindInvite:
		var o InvitationOp
		if json.Unmarshal(op.Body, &o) == nil {
			return fmt.Sprintf("make an invitation: groups %s, approve %v, admin %v, for %ds", strings.Join(o.Groups, ","), o.Approve, o.Admin, o.TTL)
		}
	case signed.KindName:
		var n NameLeaf
		if json.Unmarshal(op.Body, &n) == nil {
			if op.Op == ChangeRemove {
				return "remove the name " + n.Name
			}
			return fmt.Sprintf("set the name %s to %s", n.Name, n.Address)
		}
	case signed.KindZone:
		var z ZoneLeaf
		if json.Unmarshal(op.Body, &z) == nil {
			if op.Op == ChangeRemove {
				return "stop forwarding the zone " + z.Zone
			}
			return fmt.Sprintf("forward the zone %s to %s", z.Zone, strings.Join(z.Servers, ","))
		}
	case signed.KindPlain:
		var o PlainOp
		if json.Unmarshal(op.Body, &o) == nil {
			return fmt.Sprintf("add a plain WireGuard peer through %s: groups %s", shortKeyOf(o.Via), strings.Join(o.Groups, ","))
		}
	case signed.KindPerson:
		var x PersonLeaf
		if json.Unmarshal(op.Body, &x) == nil {
			return fmt.Sprintf("%s the keys of %s: %d key(s)", verb, x.Subject, len(x.Keys))
		}
	}
	return verb + " " + op.Kind + " " + string(op.Body)
}

// shortKeyOf is the end of a key, to tell it from others.
func shortKeyOf(k string) string {
	if len(k) > 12 {
		return "..." + k[len(k)-12:]
	}
	return k
}
