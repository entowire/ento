package cosign

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// A co-signer as a node of its network (0.72; constitution 8.6): it has an address in the network
// and a WireGuard key of its own, made here on first start and never leaving (like its signing
// key), and runs WireGuard in the process, on a network stack of its own, so that nothing else on
// its machine is reached through it. Its peers are the devices of the newest rights a majority
// signed (devices with the agent, approved and not suspended), each at its own address; it never
// starts a connection, and answers only PathCosignRights on api.CosignPort, to the device whose
// tunnel a request came through.

// wgKeyFile keeps the co-signer's WireGuard private key, base64.
const wgKeyFile = "cosign-wireguard.key"

// Node is a co-signer's tunnel with its network's devices.
type Node struct {
	s    *Server
	dev  *device.Device
	net  *netstack.Net
	addr netip.Addr
	key  wgtypes.Key

	mu    sync.Mutex
	peers map[wgtypes.Key]netip.Addr
}

// WireGuardKey is the co-signer's WireGuard public key, made on first call.
func (s *Server) WireGuardKey() (string, error) {
	k, err := s.wireGuardKey()
	if err != nil {
		return "", err
	}
	return k.PublicKey().String(), nil
}

func (s *Server) wireGuardKey() (wgtypes.Key, error) {
	path := filepath.Join(s.dir, wgKeyFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return k, err
		}
		if err := writeFile(path, []byte(k.String()+"\n")); err != nil {
			return k, err
		}
		s.logf("co-signer of %s: made its WireGuard key %s", s.network, k.PublicKey())
		return k, nil
	}
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(string(bytes.TrimSpace(b)))
}

// StartNode runs the co-signer as a node of its network at addr, WireGuard listening on UDP port.
func (s *Server) StartNode(addr netip.Addr, port int) (*Node, error) {
	key, err := s.wireGuardKey()
	if err != nil {
		return nil, err
	}
	t, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1280)
	if err != nil {
		return nil, err
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(f string, a ...any) { s.logf("co-signer: wireguard: "+f, a...) }}
	dev := device.NewDevice(t, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(key[:]), port)); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	n := &Node{s: s, dev: dev, net: tnet, addr: addr, key: key, peers: map[wgtypes.Key]netip.Addr{}}
	s.mu.Lock()
	s.onMajority = n.sync
	if s.majority != nil {
		n.sync(s.majority.Leaves)
	}
	s.mu.Unlock()
	return n, nil
}

// Close stops the node.
func (n *Node) Close() { n.dev.Close() }

// nodePeers are the devices of leaves a co-signer's tunnel admits: with the agent (no plain
// WireGuard peer), approved and not suspended, by key with their address.
func nodePeers(leaves []signed.Leaf) map[wgtypes.Key]netip.Addr {
	out := map[wgtypes.Key]netip.Addr{}
	for _, l := range leaves {
		if l.Kind != signed.KindDevice {
			continue
		}
		var d api.DeviceLeaf
		if json.Unmarshal(l.Body, &d) != nil || d.Via != "" || !d.Approved || d.Suspended {
			continue
		}
		k, err := wgtypes.ParseKey(d.Key)
		a, err2 := netip.ParseAddr(d.Address)
		if err == nil && err2 == nil && a.Is4() {
			out[k] = a
		}
	}
	return out
}

// sync makes the tunnel's peers those of leaves, touching only those that changed.
func (n *Node) sync(leaves []signed.Leaf) {
	want := nodePeers(leaves)
	n.mu.Lock()
	defer n.mu.Unlock()
	var b strings.Builder
	for k := range n.peers {
		if _, ok := want[k]; !ok {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", hex.EncodeToString(k[:]))
		}
	}
	for k, a := range want {
		if cur, ok := n.peers[k]; ok && cur == a {
			continue
		}
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", hex.EncodeToString(k[:]), a)
	}
	if b.Len() == 0 {
		return
	}
	if err := n.dev.IpcSet(b.String()); err != nil {
		n.s.logf("co-signer of %s: its tunnel's peers: %v", n.s.network, err)
		return
	}
	n.peers = want
}

// Serve answers the network's devices through the tunnel until ctx ends.
func (n *Node) Serve(ctx context.Context) error {
	ln, err := n.net.ListenTCPAddrPort(netip.AddrPortFrom(n.addr, api.CosignPort))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathCosignRights, func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		var req api.CosignRightsRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "unreadable request", http.StatusBadRequest)
			return
		}
		if len(req.Peers) > 10000 {
			http.Error(w, "too many peers", http.StatusBadRequest)
			return
		}
		out, err := n.s.DeviceRights(host, req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		n.s.logf("co-signer of %s: %s asked for its rights: rights %d", n.s.network, host, out.Signed.Statement.Count)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Peers is how many devices the tunnel admits.
func (n *Node) Peers() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.peers)
}
