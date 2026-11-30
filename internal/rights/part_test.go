package rights

import (
	"testing"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// TestPart: a device's part as a co-signer picks it: its own leaves, the rules that name it, a
// gateway it uses with that gateway's route, and nothing of a peer no rule puts in its map.
func TestPart(t *testing.T) {
	l := func(kind string, v any) signed.Leaf {
		x, err := signed.NewLeaf(kind, v)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	laptop := l(signed.KindDevice, api.DeviceLeaf{Key: "lap", Address: "100.64.1.1", Groups: []string{"laptops"}, Approved: true})
	gw := l(signed.KindDevice, api.DeviceLeaf{Key: "gw", Address: "100.64.1.2", Groups: []string{"gateways"}, Approved: true})
	other := l(signed.KindDevice, api.DeviceLeaf{Key: "other", Address: "100.64.1.3", Groups: []string{"others"}, Approved: true})
	route := l(signed.KindRoute, api.RightsRoute{Name: "office", Networks: []string{"10.1.0.0/24"}, Gateway: "gw"})
	toOffice := l(signed.KindRule, api.RightsRule{Source: "laptops", Destination: "route:office"})
	others := l(signed.KindRule, api.RightsRule{Source: "others", Destination: "others"})
	net := l(signed.KindNetwork, api.NetworkLeaf{Enforce: true})
	node := l(signed.KindNode, api.CosignerNode{Key: "k", Address: "100.64.0.241"})
	all := []signed.Leaf{laptop, gw, other, route, toOffice, others, net, node}
	part, ok := Part(all, "100.64.1.1", []string{"gw", "other", "unknown"})
	if !ok {
		t.Fatal("no device at its address")
	}
	got := map[signed.Hash]bool{}
	for _, x := range part {
		got[x.Hash()] = true
	}
	for name, x := range map[string]signed.Leaf{"laptop": laptop, "gateway": gw, "route": route, "rule": toOffice, "network": net, "co-signer": node} {
		if !got[x.Hash()] {
			t.Errorf("%s missing", name)
		}
	}
	for name, x := range map[string]signed.Leaf{"other device": other, "others' rule": others} {
		if got[x.Hash()] {
			t.Errorf("%s given", name)
		}
	}
	if _, ok := Part(all, "100.64.9.9", nil); ok {
		t.Error("a part for an address no device has")
	}
}
