package cosign

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// TestFreshAndDeviceRights: a co-signer signs freshness only of the newest rights it signed, and
// answers a device, through its tunnel, with its part of the rights a majority signed: its own
// leaves, and of the peers it names those the rights still put in its map.
func TestFreshAndDeviceRights(t *testing.T) {
	var cs []*Server
	var keys []string
	for range 3 {
		s, err := Open(t.TempDir(), "example.net", t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		cs, keys = append(cs, s), append(keys, s.PublicKey())
	}
	for _, s := range cs {
		s.SetPeers(keys)
	}
	devKey, _ := wgtypes.GeneratePrivateKey()
	laptop := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: devKey.PublicKey().String(), Address: "100.64.1.1", Groups: []string{"laptops"}, Approved: true})
	sk, _ := wgtypes.GeneratePrivateKey()
	pk, _ := wgtypes.GeneratePrivateKey()
	srvKey, prnKey := sk.PublicKey().String(), pk.PublicKey().String()
	server := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: srvKey, Address: "100.64.1.2", Groups: []string{"servers"}, Approved: true})
	printer := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: prnKey, Address: "100.64.1.3", Groups: []string{"printers"}, Approved: true})
	toServers := leaf(t, signed.KindRule, api.RightsRule{Source: "laptops", Destination: "servers"})
	toPrinters := leaf(t, signed.KindRule, api.RightsRule{Source: "laptops", Destination: "printers"})
	net := leaf(t, signed.KindNetwork, api.NetworkLeaf{Enforce: true})
	sign := func(p Proposal) signed.Signed {
		out := signed.Signed{Statement: p.Statement}
		for _, s := range cs {
			a, err := s.Sign(p)
			if err != nil {
				t.Fatal(err)
			}
			out.Signatures = append(out.Signatures, a.Signature)
		}
		return out
	}
	p1 := proposal(1, laptop, server, printer, toServers, toPrinters, net)
	s1 := sign(p1)
	if _, err := cs[0].DeviceRights("100.64.1.1", api.CosignRightsRequest{}); err == nil {
		t.Fatal("rights before a majority's are known")
	}
	f, err := cs[0].Fresh(s1)
	if err != nil || !signed.FreshSince(s1.Statement, []signed.Fresh{f, mustFresh(t, cs[1], s1)}, keys).After(time.Now().Add(-time.Minute)) {
		t.Fatalf("fresh: %v", err)
	}
	lone := s1
	lone.Signatures = lone.Signatures[:1]
	if _, err := cs[2].Fresh(lone); err == nil {
		t.Fatal("freshness of rights one co-signer signed")
	}
	// The printer's rule goes: rights 2, signed by the first two.
	p2 := proposal(2, laptop, server, printer, toServers, net)
	for _, s := range cs[:2] {
		if _, err := s.Sign(p2); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cs[0].Fresh(s1); !errors.Is(err, ErrNotNewest) {
		t.Fatalf("freshness of rights older than the newest it signed: %v", err)
	}
	// The third was down: still at rights 1, which it says are fresh.
	if _, err := cs[2].Fresh(s1); err != nil {
		t.Fatal(err)
	}

	// The device asks the third co-signer, through its tunnel.
	node, err := cs[2].StartNode(netip.MustParseAddr("100.64.0.241"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go node.Serve(ctx)
	if node.Peers() != 3 {
		t.Fatalf("the tunnel's peers: %d", node.Peers())
	}
	client := deviceTunnel(t, devKey, netip.MustParseAddr("100.64.1.1"), node)
	var sr api.SignedRights
	err = postJSON(ctx, client, "http://100.64.0.241"+api.PathCosignRights, []byte(`{"peers":["`+srvKey+`","`+prnKey+`","stranger"]}`), &sr)
	if err != nil {
		t.Fatal(err)
	}
	if sr.Signed.Statement != s1.Statement || len(sr.Fresh) != 1 || len(sr.Leaves) != 6 {
		t.Fatalf("rights %d, %d fresh, %d leaves", sr.Signed.Statement.Count, len(sr.Fresh), len(sr.Leaves))
	}
	// Answered for rights 1 alone; once a majority's rights 2 are known, the printer is left out.
	s2 := signed.Signed{Statement: p2.Statement}
	for _, s := range cs[:2] {
		a, _ := s.Sign(p2)
		s2.Signatures = append(s2.Signatures, a.Signature)
	}
	if _, err := cs[2].Sign(Proposal{Statement: p2.Statement, Leaves: p2.Leaves, Base: &Base{Signed: s2, Leaves: p2.Leaves}}); err != nil {
		t.Fatal(err)
	}
	sr = api.SignedRights{}
	if err := postJSON(ctx, client, "http://100.64.0.241"+api.PathCosignRights, []byte(`{"peers":["`+srvKey+`","`+prnKey+`"]}`), &sr); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, l := range sr.Leaves {
		kinds[l.Kind]++
	}
	if sr.Signed.Statement.Count != 2 || kinds[signed.KindDevice] != 2 || kinds[signed.KindRule] != 1 || kinds[signed.KindNetwork] != 1 {
		t.Fatalf("rights %d: %v", sr.Signed.Statement.Count, kinds)
	}
	for i, l := range sr.Leaves {
		if !signed.Belongs(l, sr.Proofs[i], sr.Signed.Statement.Root) {
			t.Fatal("a leaf without its proof")
		}
	}
}

func mustFresh(t *testing.T, s *Server, sg signed.Signed) signed.Fresh {
	t.Helper()
	f, err := s.Fresh(sg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// deviceTunnel is a device's own tunnel with a co-signer's node, in the test's process.
func deviceTunnel(t *testing.T, key wgtypes.Key, addr netip.Addr, n *Node) *http.Client {
	t.Helper()
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	cfg, _ := n.dev.IpcGet()
	lp := 0
	fmt.Sscanf(cfg[strings.Index(cfg, "listen_port=")+len("listen_port="):], "%d", &lp)
	pub := n.key.PublicKey()
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n",
		hex.EncodeToString(key[:]), hex.EncodeToString(pub[:]), lp, n.addr)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: tnet.DialContext}}
}
