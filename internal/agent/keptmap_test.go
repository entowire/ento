package agent

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"entowire.com/ento/internal/api"
)

// keptMapRunner is a runner on a fake tunnel with one control node, and a map with a peer only the
// person reaches (100.64.1.4) and one the machine reaches on tcp/1514 (100.64.1.3).
func keptMapRunner(t *testing.T) (*runner, *fakeTunnel, api.NetMap) {
	t.Helper()
	key := func() wgtypes.Key { k, _ := wgtypes.GeneratePrivateKey(); return k }
	priv, ctl := key(), key().PublicKey()
	tun := &fakeTunnel{}
	rel, err := newRelayer(netip.MustParseAddr("127.0.0.1"), 51820, t.Logf, func(*net.UDPAddr) (*net.UDPConn, error) {
		return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rel.Close() })
	controls := []api.Control{{PublicKey: ctl.String(), Address: "100.64.0.1", Endpoint: "192.0.2.1:51821"}}
	a := &runner{cfg: Config{Logf: t.Logf, StateDir: t.TempDir()}, env: netEnv{ns: netns.None()}, ifc: tun, relay: rel,
		st:    State{PrivateKey: Key(priv), Address: netip.MustParseAddr("100.64.1.9"), Network: netip.MustParsePrefix("100.64.0.0/16"), Controls: controls},
		paths: map[wgtypes.Key]*path{}, postureWake: make(chan struct{}, 1), personChanged: make(chan struct{})}
	nm := api.NetMap{Version: 7, Controls: controls, Filter: true, Network: "100.64.0.0/16",
		Self: api.Self{Address: "100.64.1.9", Approved: true, PersonActive: true, PersonSince: "2026-11-28T10:56:31.795789Z"},
		Peers: []api.Peer{
			{PublicKey: key().PublicKey().String(), Address: "100.64.1.3", Endpoints: []string{"192.0.2.3:51820"}, Machine: []string{"tcp/1514"}},
			{PublicKey: key().PublicKey().String(), Address: "100.64.1.4", Endpoints: []string{"192.0.2.4:51820"}},
		},
		Update: &api.Update{Version: "9.9.9"}}
	return a, tun, nm
}

// Constitution 2.7: a device that starts while no control node answers applies the map it kept,
// for up to 7 days; after the machine restarted, without its person's rights.
func TestKeptMap(t *testing.T) {
	a, tun, nm := keptMapRunner(t)
	a.keepMap(nm)
	k, ok, why := loadKeptMap(a.cfg.StateDir, "100.64.1.9", time.Now())
	if !ok || k.Map.Version != 7 || len(k.Map.Peers) != 2 || k.Map.Update != nil || k.BootID != bootID() {
		t.Fatalf("kept: %v %q %+v", ok, why, k)
	}
	if fi, err := os.Stat(filepath.Join(a.cfg.StateDir, keptMapFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the kept map's file: %v %v (it holds preshared keys)", fi, err)
	}
	for _, c := range []struct {
		name, address string
		at            time.Time
	}{
		{"another address's", "100.64.1.10", time.Now()},
		{"older than 7 days", "100.64.1.9", time.Now().Add(keptMapLife + time.Minute)},
		{"from before the clock went back", "100.64.1.9", time.Now().Add(-time.Hour)},
	} {
		if _, ok, why := loadKeptMap(a.cfg.StateDir, c.address, c.at); ok || why == "" {
			t.Errorf("%s: used (%q)", c.name, why)
		}
	}

	// The control nodes moved since the map was kept (moved.go writes the state, not the map): the
	// kept map does not put the old endpoint back.
	moved := slices.Clone(a.st.Controls)
	moved[0].Endpoint = "192.0.2.99:51821"
	a.st.Controls = moved

	// The agent restarted, not the machine: the person's rights stay as they were.
	a.restoreMap()
	if a.st.Controls[0].Endpoint != "192.0.2.99:51821" {
		t.Fatalf("the kept map put the control node's old endpoint back: %s", a.st.Controls[0].Endpoint)
	}
	if a.held || a.keptFrom.IsZero() || len(tun.peers) != 3 || tun.filter == nil || tun.filter.person == nil || tun.filter.person.held {
		t.Fatalf("restored after the agent restarted: held=%v keptFrom=%v peers=%d", a.held, a.keptFrom, len(tun.peers))
	}
	if a.version != 0 {
		t.Fatalf("the kept map set the map version to %d: the control node's next map must replace it", a.version)
	}

	// The machine restarted: the device's own rights only, its person's traffic dropped.
	k.BootID = "another boot"
	b, _ := json.Marshal(k)
	if err := os.WriteFile(filepath.Join(a.cfg.StateDir, keptMapFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	a.restoreMap()
	if !a.held || tun.filter == nil || tun.filter.person == nil || !tun.filter.person.held {
		t.Fatalf("restored after the machine restarted: the person's traffic is not held back (held=%v)", a.held)
	}
	if !strings.Contains(tun.filter.key, "held=true") {
		t.Fatal("holding back does not change the filter's key: it would not be applied again")
	}

	// A control node answers: its map replaces the kept one, and nothing is held back any more.
	a.heard()
	if err := a.apply(nm); err != nil {
		t.Fatal(err)
	}
	if a.held || !a.keptFrom.IsZero() || tun.filter.person.held {
		t.Fatal("still held back after a control node answered")
	}
}

// What a restarted device sends with its person's rights only is dropped in the agent's own
// WireGuard; the machine's traffic and the control plane's pass.
func TestHeldPersonTraffic(t *testing.T) {
	nm := api.NetMap{Filter: true, Network: "100.64.0.0/16", Self: api.Self{Address: "100.64.1.9", PersonActive: true},
		Controls: []api.Control{{Address: "100.64.0.1"}},
		Peers:    []api.Peer{{Address: "100.64.1.3", Machine: []string{"tcp/1514"}}, {Address: "100.64.1.4"}}}
	f := filterFromMap(nm)
	r := *f.person
	r.held = true
	f.countPerson(&r)
	self := "100.64.1.9"
	dev := &queuedTUN{packets: [][]byte{
		ipv4(self, "100.64.1.4", 6, 40000, 22, tcpSYN),   // the person's: dropped
		ipv4(self, "100.64.1.3", 6, 40000, 1514, tcpSYN), // the machine's
		ipv4(self, "100.64.1.3", 6, 40000, 22, tcpSYN),   // the person's: dropped
		ipv4(self, "100.64.0.1", 6, 40000, 80, tcpSYN),   // the control plane
	}}
	ft := newFilterTUN(dev)
	ft.set(f)
	bufs := make([][]byte, 4)
	for i := range bufs {
		bufs[i] = make([]byte, 100)
	}
	sizes := make([]int, 4)
	n, err := ft.Read(bufs, sizes, 0)
	if err != nil || n != 2 {
		t.Fatalf("read %d packets (%v), want the machine's and the control plane's", n, err)
	}
	for i, from := range []int{1, 3} { // the packets kept, in order
		if got, want := bufs[i][:sizes[i]], dev.sent[from]; string(got) != string(want) {
			t.Errorf("packet %d is not packet %d as sent", i, from)
		}
	}
	if ft.person.Load() != 0 {
		t.Error("held-back traffic counted as the person's activity: it would keep the session open")
	}
}

// queuedTUN is a tun.Device whose Read hands out its packets once, all in one batch.
type queuedTUN struct {
	tun.Device
	packets [][]byte
	sent    [][]byte
}

func (q *queuedTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for ; n < len(q.packets) && n < len(bufs); n++ {
		sizes[n] = copy(bufs[n][offset:], q.packets[n])
	}
	q.sent, q.packets = q.packets[:n], q.packets[n:]
	return n, nil
}
