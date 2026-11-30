package rights

import (
	"slices"
	"testing"

	"entowire.com/ento/internal/api"
)

type posture map[int64]bool // device -> passes every check

func (p posture) Passes(id int64, _ []string) bool { return p[id] }

func TestSources(t *testing.T) {
	signedIn := Device{ID: 1, Groups: []string{"device:laptops", "engineers"}, PersonOn: true}
	nobody := Device{ID: 2, Groups: []string{"device:laptops"}}
	for _, c := range []struct {
		src  string
		d    Device
		want bool
	}{
		{"device:laptops", nobody, true},
		{"engineers on device:laptops", signedIn, true},
		{"engineers on device:servers", signedIn, false},
		{"engineers", nobody, false},
		{"*signed-in on device:laptops", signedIn, true},
		{"*signed-in on device:laptops", nobody, false},
		{"*nobody on device:laptops", nobody, true},
		{"*nobody on device:laptops", signedIn, false},
		{"laptops", nobody, true}, // a plain name of a rule before 0.53 (3.3)
		{"*", nobody, true},
		{"route:office", signedIn, false},
		{"service:wiki", signedIn, false},
	} {
		if got := InGroup(c.d, c.src); got != c.want {
			t.Errorf("InGroup(%v, %q) = %v, want %v", c.d.Groups, c.src, got, c.want)
		}
	}
}

func TestAllowedAndAccept(t *testing.T) {
	laptop := Device{ID: 1, Groups: []string{"device:laptops"}}
	server := Device{ID: 2, Groups: []string{"device:servers"}}
	other := Device{ID: 3, Groups: []string{"device:printers"}}
	rules := []Rule{{Source: "device:laptops", Destination: "device:servers", OneWay: true, Ports: []string{"tcp/22"}}}
	if !Allowed(laptop, server, rules, nil) || !Allowed(server, laptop, rules, nil) {
		t.Fatal("a rule puts both ends in each other's maps")
	}
	if Allowed(laptop, other, rules, nil) {
		t.Fatal("no rule, no map")
	}
	if got := Accept(server, laptop, rules, nil); !slices.Equal(got, []string{"tcp/22"}) {
		t.Fatalf("the server accepts %v from the laptop, want tcp/22", got)
	}
	if got := Accept(laptop, server, rules, nil); got != nil {
		t.Fatalf("one way: the laptop accepts %v from the server, want nothing", got)
	}
	both := []Rule{{Source: "device:laptops", Destination: "device:servers", Ports: []string{"tcp/22"}}}
	if got := Accept(laptop, server, both, nil); !slices.Equal(got, []string{"tcp/22"}) {
		t.Fatalf("both ways: the laptop accepts %v from the server", got)
	}
}

func TestPosture(t *testing.T) {
	laptop := Device{ID: 1, Groups: []string{"device:laptops"}}
	server := Device{ID: 2, Groups: []string{"device:servers"}}
	rules := []Rule{{Source: "device:laptops", Destination: "device:servers", OneWay: true, Ports: []string{"all"}, Posture: []string{"disk"}}}
	if Allowed(laptop, server, rules, nil) || Accept(server, laptop, rules, nil) != nil {
		t.Fatal("no posture results: a rule with checks lets nothing through")
	}
	if Allowed(laptop, server, rules, posture{1: false, 2: true}) {
		t.Fatal("the source fails its check")
	}
	// Only the source is asked: the server failing does not matter.
	if !Allowed(laptop, server, rules, posture{1: true, 2: false}) {
		t.Fatal("the source passes")
	}
	route := []Rule{{Source: "device:laptops", Destination: "route:office", Ports: []string{"tcp/443"}, Posture: []string{"disk"}}}
	if _, ok := RouteAccess(laptop, "office", route, posture{1: false}); ok {
		t.Fatal("route: the source fails its check")
	}
	if p, ok := RouteAccess(laptop, "office", route, posture{1: true}); !ok || !slices.Equal(p, []string{"tcp/443"}) {
		t.Fatalf("route: %v %v", p, ok)
	}
}

func TestCheck(t *testing.T) {
	nm := api.NetMap{
		Self: api.Self{PersonActive: true},
		Peers: []api.Peer{
			{PublicKey: "k1", Hostname: "laptop", Accept: []string{"tcp/22"}},
			{PublicKey: "k2", Hostname: "printer", Machine: []string{"tcp/9100"}},
		},
		Rights: &api.MapRights{
			Self: api.RightsDevice{Groups: []string{"device:servers"}, MachineGroups: []string{"device:servers"}, MachineApproved: true},
			Peers: map[string]api.RightsDevice{
				"k1": {Groups: []string{"device:laptops"}},
				"k2": {Groups: []string{"device:printers"}},
			},
			Rules: []api.RightsRule{
				{Source: "device:laptops", Destination: "device:servers", OneWay: true, Ports: []string{"tcp/22"}},
				{Source: "device:servers", Destination: "device:printers", OneWay: true, Ports: []string{"tcp/9100"}},
			},
		},
	}
	if d := Check(nm); d != "" {
		t.Fatalf("agreeing map: %s", d)
	}
	nm.Peers[1].Accept = []string{"all"} // the control nodes let the printer in: the device does not
	if d := Check(nm); d != "printer: accept nothing, the map all" {
		t.Fatalf("got %q", d)
	}
	nm.Peers[1].Accept = nil
	delete(nm.Rights.Peers, "k2")
	if d := Check(nm); d != "printer: no rights" {
		t.Fatalf("got %q", d)
	}
	nm.Rights = nil
	if d := Check(nm); d != "" {
		t.Fatalf("no rights: %q", d)
	}
}

func TestCheckRoutes(t *testing.T) {
	nm := api.NetMap{
		Self: api.Self{Routes: []string{"10.1.0.0/24"}},
		Peers: []api.Peer{
			{PublicKey: "gw", Hostname: "office", Routes: []string{"192.168.1.0/24"}, Exits: []api.ExitOffer{{Route: "net", Default: true}}},
			{PublicKey: "lp", Hostname: "laptop", RouteAccept: []api.RouteRule{{Network: "10.1.0.0/24", Ports: []string{"tcp/443"}}}},
		},
		Rights: &api.MapRights{
			Self: api.RightsDevice{Groups: []string{"device:servers"}},
			Peers: map[string]api.RightsDevice{
				"gw": {Groups: []string{"device:gateways"}},
				"lp": {Groups: []string{"device:laptops"}},
			},
			Rules: []api.RightsRule{
				{Source: "device:servers", Destination: "route:office", Ports: []string{"all"}},
				{Source: "device:servers", Destination: "route:net", Ports: []string{"all"}},
				{Source: "device:laptops", Destination: "route:lab", Ports: []string{"tcp/443"}},
			},
			Routes: []api.RightsRoute{
				{Name: "office", Networks: []string{"192.168.1.0/24"}, Gateway: "gw"},
				{Name: "net", Exit: true, Default: true, Gateway: "gw"},
				{Name: "lab", Networks: []string{"10.1.0.0/24"}}, // served by this device
			},
		},
	}
	if d := Check(nm); d != "" {
		t.Fatalf("agreeing map: %s", d)
	}
	nm.Peers[0].Routes = append(nm.Peers[0].Routes, "172.16.0.0/16") // a route no rule gives
	if d := Check(nm); d != "office: routes 192.168.1.0/24, the map 172.16.0.0/16,192.168.1.0/24" {
		t.Fatalf("got %q", d)
	}
	nm.Peers[0].Routes = nm.Peers[0].Routes[:1]
	nm.Peers[1].RouteAccept[0].Ports = []string{"all"}
	if d := Check(nm); d != "laptop: route accept 10.1.0.0/24 tcp/443, the map 10.1.0.0/24 all" {
		t.Fatalf("got %q", d)
	}
	nm.Peers[1].RouteAccept[0].Ports = []string{"tcp/443"}
	nm.Rights.Rules = nm.Rights.Rules[:2] // the laptop no longer reaches lab: it has no reason to be here
	nm.Peers[1].RouteAccept = nil
	if d := Check(nm); d != "laptop: in the map, but no rule or route puts it there" {
		t.Fatalf("got %q", d)
	}
}

func TestEnforce(t *testing.T) {
	nm := api.NetMap{
		Self: api.Self{PersonActive: true},
		Peers: []api.Peer{
			{PublicKey: "k1", Hostname: "laptop", Accept: []string{"all"}}, // the map lets it open everything
			{PublicKey: "k2", Hostname: "printer"},                          // no signed rule puts it there
			{PublicKey: "k3", Hostname: "stranger"},                         // not in the signed rights
		},
	}
	r := api.MapRights{
		Self: api.RightsDevice{Groups: []string{"device:servers"}},
		Peers: map[string]api.RightsDevice{
			"k1": {Groups: []string{"device:laptops"}},
			"k2": {Groups: []string{"device:printers"}},
		},
		Rules: []api.RightsRule{{Source: "device:laptops", Destination: "device:servers", OneWay: true, Ports: []string{"tcp/22"}}},
	}
	got := Enforce(nm, r)
	if len(got.Peers) != 1 || got.Peers[0].Hostname != "laptop" || !slices.Equal(got.Peers[0].Accept, []string{"tcp/22"}) {
		t.Fatalf("enforced: %+v", got.Peers)
	}
	if got.Self.PersonActive {
		t.Fatal("a person the signed rights do not have signed in keeps their rights")
	}
}
