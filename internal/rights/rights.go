// devices are in each other's maps, what one may open on the other, and what a device may reach
// through a route. It is pure: devices, rules and posture results in, decisions out, with no store,
// clock or network, so that the control nodes and, later, the devices themselves (checking what the
// co-signers signed, constitution 8.3) decide the same from the same rights.
package rights

import (
	"slices"
	"strings"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/ports"
)

// everyone signed in, nobody signed in, or anyone (signed in or not), on a device group or any
// device. It is kept as one string:
//
//	engineers on device:laptops   engineers signed in on a device of laptops
//	*signed-in on device:servers  anyone signed in, on a device of servers
//	device:servers                anyone or nobody, on a device of servers (as before 0.53)
//	engineers                     engineers signed in, on any device (as before 0.53)
//
// so that a control node older than 0.53 matches no device with a new one: it lets less through,
// never more. Names with "*" are no group's (people groups are lowercase letters, digits, - _ / :).
const (
	// WhoAnyone: whoever is signed in on the device, or nobody.
	WhoAnyone = "*"
	// WhoSignedIn: anyone signed in on the device (Everyone in the constitution).
	WhoSignedIn = "*signed-in"
	// WhoNobody: a device with nobody signed in.
	WhoNobody = "*nobody"
	// OnSep joins who and the device group in a rule's source.
	OnSep = " on "
	// DevicePrefix marks a device group.
	DevicePrefix = "device:"
	// RoutePrefix marks a rule's destination that is a route, not a group.
	RoutePrefix = "route:"
	// ServicePrefix marks a rule's destination that is a forwarded service (by name, no ports).
	ServicePrefix = "service:"
)

// Device is what the rules see of a device.
type Device struct {
	ID int64
	// Groups are its rights' groups now: its device groups, and its person's people groups while
	// that person is signed in with their rights.
	Groups []string
	// PersonOn: a person is signed in on it with their rights now.
	PersonOn bool
}

type Rule struct {
	Source      string
	Destination string
	// Posture names the checks the source's devices must pass.
	Posture []string
	// OneWay: only the source opens connections (0.52); otherwise both ends do.
	OneWay bool
	Ports  []string
}

// Posture says whether a device passes posture checks. A nil Posture passes only no checks.
type Posture interface {
	Passes(device int64, checks []string) bool
}

func passes(ps Posture, d Device, checks []string) bool {
	if len(checks) == 0 {
		return true
	}
	if ps == nil {
		return false
	}
	return ps.Passes(d.ID, checks)
}

// IsDeviceGroup reports whether g names a device group.
func IsDeviceGroup(g string) bool { return strings.HasPrefix(g, DevicePrefix) }

// IsRoute reports whether a rule's destination is a route.
func IsRoute(dest string) bool { return strings.HasPrefix(dest, RoutePrefix) }

// IsService reports whether a rule's destination is a forwarded service.
func IsService(g string) bool { return strings.HasPrefix(g, ServicePrefix) }

// HasGroup reports whether groups hold g; a plain name of a rule written before 0.53 matches a
// device group of that name too (3.3).
func HasGroup(groups []string, g string) bool {
	return slices.Contains(groups, g) || !strings.Contains(g, ":") && slices.Contains(groups, DevicePrefix+g)
}

// SplitSource gives a rule's source as who and the device group it is on ("" for any device). A
// device group alone is anyone on it; a people group alone, its people on any device.
func SplitSource(src string) (who, on string) {
	if i := strings.LastIndex(src, OnSep+DevicePrefix); i >= 0 {
		return src[:i], src[i+len(OnSep):]
	}
	if IsDeviceGroup(src) {
		return WhoAnyone, src
	}
	return src, ""
}

// JoinSource is the source for who on a device group ("" or "*": any device), in its shortest
// form: anyone on a group is the group alone, as rules were written before 0.53.
func JoinSource(who, on string) string {
	if on == "*" {
		on = ""
	}
	switch {
	case on == "":
		return who
	case who == WhoAnyone:
		return on
	}
	return who + OnSep + on
}

// WhoMatches reports whether who (a rule source's people side) holds for d.
func WhoMatches(d Device, who string) bool {
	switch who {
	case WhoAnyone:
		return true
	case WhoSignedIn:
		return d.PersonOn
	case WhoNobody:
		return !d.PersonOn
	}
	// A people group: the person signed in on d is in it (their groups count only while they are).
	return HasGroup(d.Groups, who)
}

// SourceIn reports whether d is one of a composite source's devices (who on a device group).
func SourceIn(d Device, src string) bool {
	who, on := SplitSource(src)
	if on != "" && !slices.Contains(d.Groups, on) {
		return false
	}
	return WhoMatches(d, who)
}

// InGroup reports whether d is in group g ("*": every device), or one of a rule's source devices
// (who on a device group). A route and a forwarded service are no group: rules to them are applied
// by RouteAccess and by the control nodes' forwarding.
func InGroup(d Device, g string) bool {
	switch {
	case IsRoute(g) || IsService(g):
		return false
	case g == "*":
		return true
	case strings.HasPrefix(g, "*") || strings.Contains(g, OnSep):
		return SourceIn(d, g)
	}
	return HasGroup(d.Groups, g)
}

// eligible reports whether d may use rule r as far as its posture checks go: a device that is not
// among the rule's sources is not asked; one that is must pass them.
func eligible(d Device, r Rule, ps Posture) bool {
	return len(r.Posture) == 0 || !InGroup(d, r.Source) || passes(ps, d, r.Posture)
}

// Allowed reports whether a rule lets a and b reach each other, in either direction: then each is
// in the other's map. A rule that requires posture checks leaves out each of its source devices
// that fails one of them (also where that device is in its destination group too).
func Allowed(a, b Device, rules []Rule, ps Posture) bool {
	for _, r := range rules {
		if !(InGroup(a, r.Source) && InGroup(b, r.Destination)) && !(InGroup(b, r.Source) && InGroup(a, r.Destination)) {
			continue
		}
		if eligible(a, r, ps) && eligible(b, r, ps) {
			return true
		}
	}
	return false
}

// Accept is what p may open on self: the union of the ports of every rule that lets p open
// connections to self (posture checks as for Allowed); empty when none does (p is in self's map only
// to answer self's own connections, through a one-way rule).
func Accept(self, p Device, rules []Rule, ps Posture) []string {
	var lists [][]string
	for _, r := range rules {
		if !eligible(self, r, ps) || !eligible(p, r, ps) {
			continue
		}
		if InGroup(p, r.Source) && InGroup(self, r.Destination) || !r.OneWay && InGroup(p, r.Destination) && InGroup(self, r.Source) {
			lists = append(lists, r.Ports)
		}
	}
	if len(lists) == 0 {
		return nil
	}
	return ports.Union(lists...)
}

// RouteAccess returns the ports the rules give d in the route named route (ok false: none reaches
// it). A rule's posture checks apply to d.
func RouteAccess(d Device, route string, rules []Rule, ps Posture) ([]string, bool) {
	var lists [][]string
	for _, r := range rules {
		if r.Destination != RoutePrefix+route || !InGroup(d, r.Source) || !passes(ps, d, r.Posture) {
			continue
		}
		lists = append(lists, r.Ports)
	}
	if len(lists) == 0 {
		return nil, false
	}
	return ports.Union(lists...), true
}

// isolatedGroups are the names of the built-in device group isolated (the second from networks
// older than 0.44): a device in it has no rights, whoever is signed in on it (constitution 4.3).
var isolatedGroups = []string{DevicePrefix + "isolated", "isolated"}

// Compose is a device's rights from its signed leaves (api.DeviceLeaf, its session and posture, nil
// when it has none), as the control nodes derive them: its groups, and its person's while they are
// signed in on it unless it is isolated; with self, its machine layer's alone too.
func Compose(d api.DeviceLeaf, s *api.SessionLeaf, p *api.PostureLeaf, self bool) api.RightsDevice {
	isolated := slices.ContainsFunc(d.Groups, func(g string) bool { return slices.Contains(isolatedGroups, g) })
	out := api.RightsDevice{Groups: slices.Clone(d.Groups)}
	if s != nil && !isolated {
		for _, g := range s.Groups {
			if !slices.Contains(out.Groups, g) {
				out.Groups = append(out.Groups, g)
			}
		}
		out.PersonOn = s.Person != ""
	}
	if p != nil {
		out.Passes = p.Passes
	}
	if self {
		out.MachineGroups = slices.Clone(d.Groups)
		out.MachineApproved = d.Approved && !isolated && !d.Suspended
	}
	return out
}
