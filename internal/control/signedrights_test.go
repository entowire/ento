package control

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/cosign"
	"entowire.com/ento/internal/ipam"
	"entowire.com/ento/internal/rights"
	"entowire.com/ento/internal/signed"
	"entowire.com/ento/internal/sshsig"
	"entowire.com/ento/internal/store"
)

// TestSignedRights: with three co-signers, one of them down, every device's map carries its part of
// the signed rights, which checks as the device checks it and holds the rights the map was decided
// from; the same rights keep their count, new ones get a higher one.
func TestSignedRights(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	space, _ := ipam.New(netip.MustParsePrefix("100.64.0.0/16"))
	network := space.Prefix.String()
	var urls, keys []string
	for i := range 3 {
		cs, err := cosign.Open(t.TempDir(), network, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, cs.PublicKey())
		if i == 1 {
			urls = append(urls, "http://127.0.0.1:1") // down
			continue
		}
		hs := httptest.NewServer(cs.Handler())
		t.Cleanup(hs.Close)
		urls = append(urls, hs.URL)
	}
	st := store.NewMemory(space)
	key, _ := wgtypes.GeneratePrivateKey()
	port := freeUDPPort(t)
	srv, err := Start(ctx, Config{Name: "c1", PrivateKey: key, ListenPort: port, Endpoint: fmt.Sprintf("127.0.0.1:%d", port),
		Space: space, Store: st, Logf: t.Logf, Cosigners: urls, CosignerKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	admin := adminOf(t, ctx, srv, st, "ops-laptop", "admins")
	device := func(name string, groups ...string) *testClient {
		tok, _, _ := IssueToken(ctx, st, TokenOptions{Approve: true, Groups: groups, Name: name})
		srv.checkVersion(ctx)
		c, _ := enroll(t, tok, name)
		return c
	}
	gw := device("office-gw", "gateways")
	laptop := device("laptop-1", "staff")
	server := device("db-1", "servers")
	if code := admin.do(t, "POST", api.PathRoutes, api.Route{Name: "office", Networks: []string{"192.168.10.0/24"}, Via: "office-gw"}, nil); code != http.StatusCreated {
		t.Fatalf("route: HTTP %d", code)
	}
	for _, p := range []api.Policy{
		{Source: "staff", Destination: "servers", Ports: []string{"tcp/5432"}},
		{Source: "staff", Destination: "route:office"},
	} {
		if code := admin.do(t, "POST", api.PathPolicies, p, nil); code != http.StatusCreated {
			t.Fatalf("policy %+v: HTTP %d", p, code)
		}
	}
	// A person signed in on the laptop, whose group alone opens ssh on the server.
	if code := admin.do(t, "POST", api.PathPolicies, api.Policy{Source: "engineers", On: "staff", Destination: "servers", Ports: []string{"tcp/22"}}, nil); code != http.StatusCreated {
		t.Fatalf("person policy: HTTP %d", code)
	}
	if p, err := st.PeerByPublicKey(ctx, laptop.key.PublicKey()); err == nil {
		on, sub, groups := true, "sub-ann", []string{"engineers"}
		if _, err := st.UpdatePeer(ctx, p.ID, store.PeerUpdate{User: &sub, PersonActive: &on, PersonApproved: &on, PersonGroups: &groups}); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatal(err)
	}
	srv.checkVersion(ctx)
	check := func(c *testClient) *signed.Statement {
		t.Helper()
		var nm api.NetMap
		c.do(t, "GET", api.PathNetMap, nil, &nm)
		if nm.Signed == nil {
			t.Fatal("no signed rights in the map")
		}
		d, seen := rights.CheckSigned(nm, nil)
		if d != "" || seen == nil {
			t.Fatalf("signed rights: %s", d)
		}
		if len(nm.Signed.Signed.Signatures) != 2 {
			t.Fatalf("%d signatures, want 2 (one co-signer is down)", len(nm.Signed.Signed.Signatures))
		}
		return seen
	}
	first := check(laptop)
	var nm api.NetMap
	server.do(t, "GET", api.PathNetMap, nil, &nm)
	for _, p := range nm.Peers {
		if p.Hostname == "laptop-1" && !slices.Contains(p.Accept, "tcp/22") {
			t.Fatalf("the server does not let the signed-in engineer's ssh in: %v", p.Accept)
		}
	}
	for _, c := range []*testClient{gw, server, admin} {
		if s := check(c); *s != *first {
			t.Fatalf("one version, two signed rights: %+v and %+v", first, s)
		}
	}
	// A change of the rights: a higher count.
	if code := admin.do(t, "POST", api.PathPolicies, api.Policy{Source: "servers", Destination: "gateways", Ports: []string{"icmp"}}, nil); code != http.StatusCreated {
		t.Fatalf("policy: HTTP %d", code)
	}
	srv.checkVersion(ctx)
	if s := check(laptop); s.Count <= first.Count || s.Root == first.Root {
		t.Fatalf("new rights %+v after %+v", s, first)
	}
}

// TestPersonKeysAPI: full administration adds and removes a person's SSH keys, found by what a
// device they signed in on knows of them; a key in a file comes with a warning; keys are rights (a
// new version).
func TestPersonKeysAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, st := startTestNetwork(t, ctx, "100.64.0.0/16")
	admin := adminOf(t, ctx, srv, st, "ops-laptop", "admins")
	peers, _ := st.Peers(ctx)
	var who store.Peer
	for _, p := range peers {
		if p.User != "" {
			who = p
		}
	}
	if who.User == "" {
		t.Fatal("no one signed in")
	}
	const fileKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGlUU6l/N5j+1ks2uC5GAsCZwVNdbj4NhPd1BSOVy7YE ann@laptop"
	if code := admin.do(t, "POST", api.PathPersonKeys, api.AddPersonKeyRequest{Person: "nobody@example.com", Key: fileKey}, nil); code != http.StatusNotFound {
		t.Fatalf("someone no device has had: HTTP %d", code)
	}
	if code := admin.do(t, "POST", api.PathPersonKeys, api.AddPersonKeyRequest{Person: who.User, Key: "not a key"}, nil); code != http.StatusBadRequest {
		t.Fatalf("not a key: HTTP %d", code)
	}
	v0, _ := st.Version(ctx)
	var k api.PersonKey
	if code := admin.do(t, "POST", api.PathPersonKeys, api.AddPersonKeyRequest{Person: who.User, Key: fileKey}, &k); code != http.StatusCreated {
		t.Fatalf("add: HTTP %d", code)
	}
	if k.Person != who.User || k.Hardware || k.Warning == "" || strings.HasSuffix(k.Key, "ann@laptop") {
		t.Fatalf("added: %+v", k)
	}
	if code := admin.do(t, "POST", api.PathPersonKeys, api.AddPersonKeyRequest{Person: who.User, Key: fileKey}, nil); code != http.StatusConflict {
		t.Fatalf("twice: HTTP %d", code)
	}
	var keys []api.PersonKey
	admin.do(t, "GET", api.PathPersonKeys, nil, &keys)
	if len(keys) != 1 || keys[0].Key != k.Key {
		t.Fatalf("listed: %+v", keys)
	}
	if v, _ := st.Version(ctx); v <= v0 {
		t.Fatal("a person's key is a change of rights: no new version")
	}
	if code := admin.do(t, "DELETE", api.PathPersonKeys, api.AddPersonKeyRequest{Person: who.User, Key: fileKey}, nil); code != http.StatusNoContent {
		t.Fatalf("remove: HTTP %d", code)
	}
	admin.do(t, "GET", api.PathPersonKeys, nil, &keys)
	if len(keys) != 0 {
		t.Fatalf("after removing: %+v", keys)
	}
}

// TestSignedChanges: an administrator prepares a rule, signs it with their SSH key and sends it;
// the co-signers find it signed by them, as the rights signed before have them, and a rule added
// unsigned not; a signature of another change is refused.
func TestSignedChanges(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	space, _ := ipam.New(netip.MustParsePrefix("100.64.0.0/16"))
	var urls, keys []string
	for range 3 {
		cs, err := cosign.Open(t.TempDir(), space.Prefix.String(), t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(cs.Handler())
		t.Cleanup(hs.Close)
		urls, keys = append(urls, hs.URL), append(keys, cs.PublicKey())
	}
	var mu sync.Mutex
	var logs []string
	logf := func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		mu.Unlock()
		t.Logf(f, a...)
	}
	st := store.NewMemory(space)
	key, _ := wgtypes.GeneratePrivateKey()
	port := freeUDPPort(t)
	srv, err := Start(ctx, Config{Name: "c1", PrivateKey: key, ListenPort: port, Endpoint: fmt.Sprintf("127.0.0.1:%d", port),
		Space: space, Store: st, Logf: logf, Cosigners: urls, CosignerKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	admin := adminOf(t, ctx, srv, st, "ops-laptop", "admins")
	self, _ := st.PeerByPublicKey(ctx, admin.key.PublicKey())
	_, priv, _ := ed25519.GenerateKey(nil)
	signer, _ := ssh.NewSignerFromKey(priv)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if code := admin.do(t, "POST", api.PathPersonKeys, api.AddPersonKeyRequest{Person: self.User, Key: line}, nil); code != http.StatusCreated {
		t.Fatalf("the admin's key: HTTP %d", code)
	}
	signRights := func() {
		t.Helper()
		srv.checkVersion(ctx)
		var nm api.NetMap
		admin.do(t, "GET", api.PathNetMap, nil, &nm)
		if nm.Signed == nil {
			t.Fatal("no signed rights")
		}
	}
	signRights() // the rights with the admin's key: what the next change is checked against
	rule := api.Policy{Source: "staff", Destination: "servers", Ports: []string{"tcp/5432"}}
	admin.header = http.Header{api.HeaderChange: {"prepare"}}
	var prep api.ChangeToSign
	if code := admin.do(t, "POST", api.PathPolicies, rule, &prep); code != http.StatusOK || len(prep.Change.Ops) != 1 || !slices.Contains(prep.Keys, line) {
		t.Fatalf("prepare: HTTP %d %+v", code, prep)
	}
	if pols, _ := st.Policies(ctx); len(pols) != 0 {
		t.Fatal("a prepared change was made")
	}
	msg, _ := json.Marshal(prep.Change)
	sig, err := sshsig.Sign(signer, api.ChangeNamespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	header := func(c api.Change, sig []byte) http.Header {
		b, _ := json.Marshal(api.SignedChange{Change: c, Signature: string(sig)})
		return http.Header{api.HeaderChangeSignature: {base64.StdEncoding.EncodeToString(b)}}
	}
	// The signature of this change, sent with another one: refused.
	admin.header = header(prep.Change, sig)
	if code := admin.do(t, "POST", api.PathPolicies, api.Policy{Source: "staff", Destination: "servers"}, nil); code != http.StatusForbidden {
		t.Fatalf("another change with this signature: HTTP %d", code)
	}
	if code := admin.do(t, "POST", api.PathPolicies, rule, nil); code != http.StatusCreated {
		t.Fatalf("signed: HTTP %d", code)
	}
	admin.header = nil
	signRights()
	unsigned := api.Policy{Source: "staff", Destination: "printers", Ports: []string{"tcp/9100"}}
	if code := admin.do(t, "POST", api.PathPolicies, unsigned, nil); code != http.StatusCreated {
		t.Fatalf("unsigned: HTTP %d", code)
	}
	signRights()
	mu.Lock()
	var signedLine, unsignedLine bool
	for _, l := range logs {
		if strings.Contains(l, `"destination":"servers"`) && strings.Contains(l, "added (signed by "+self.User+" on ") {
			signedLine = true
		}
		if strings.Contains(l, `"destination":"printers"`) && strings.Contains(l, "added (needs an administrator's key)") {
			unsignedLine = true
		}
	}
	if !signedLine || !unsignedLine {
		t.Fatalf("signed %v, unsigned %v in\n%s", signedLine, unsignedLine, strings.Join(logs, "\n"))
	}
	mu.Unlock()

	// Every other kind of change, prepared, signed and made as ento admin does.
	signedDo := func(method, path string, in any, out ...any) {
		t.Helper()
		admin.header = http.Header{api.HeaderChange: {"prepare"}}
		var prep api.ChangeToSign
		if code := admin.do(t, method, path, in, &prep); code != http.StatusOK || len(prep.Change.Ops) == 0 {
			t.Fatalf("prepare %s %s: HTTP %d %+v", method, path, code, prep)
		}
		msg, _ := json.Marshal(prep.Change)
		sig, err := sshsig.Sign(signer, api.ChangeNamespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		admin.header = header(prep.Change, sig)
		var o any
		if len(out) > 0 {
			o = out[0]
		}
		if code := admin.do(t, method, path, in, o); code >= 300 {
			t.Fatalf("%s %s: HTTP %d", method, path, code)
		}
		admin.header = nil
		signRights()
	}
	tok, _, _ := IssueToken(ctx, st, TokenOptions{Approve: true, Groups: []string{"gateways"}, Name: "gw-1"})
	srv.checkVersion(ctx)
	gwc, _ := enroll(t, tok, "gw-1")
	gw, _ := st.PeerByPublicKey(ctx, gwc.key.PublicKey())
	signRights()
	groups := []string{"device:gateways", "device:lan"}
	signedDo("PATCH", fmt.Sprintf("%s/%d", api.PathPeers, gw.ID), api.UpdatePeerRequest{Groups: &groups})
	signedDo("POST", api.PathRoutes, api.Route{Name: "office", Networks: []string{"192.168.10.0/24"}, Via: "gw-1"})
	signedDo("DELETE", api.PathRoutes+"/office", nil)
	_, priv2, _ := ed25519.GenerateKey(nil)
	second, _ := ssh.NewSignerFromKey(priv2)
	signedDo("POST", api.PathPersonKeys, api.AddPersonKeyRequest{Person: self.User, Key: string(ssh.MarshalAuthorizedKey(second.PublicKey()))})
	signedDo("DELETE", fmt.Sprintf("%s/%d", api.PathPeers, gw.ID), nil)
	// A plain WireGuard peer through a Linux gateway with an endpoint.
	tok3, _, _ := IssueToken(ctx, st, TokenOptions{Approve: true, Groups: []string{"servers"}, Name: "lin-gw"})
	srv.checkVersion(ctx)
	_, linRes := enrollAs(t, tok3, "lin-gw", "linux")
	lin, _ := st.PeerByAddress(ctx, netip.MustParseAddr(linRes.Address))
	if _, _, err := st.ObservePeer(ctx, lin.PublicKey, "198.51.100.7:51830", time.Now()); err != nil {
		t.Fatal(err)
	}
	signRights()
	var plain api.PlainResponse
	signedDo("POST", api.PathPlain, api.PlainRequest{Name: "printer-2", Via: "lin-gw", Groups: []string{"printers"}}, &plain)
	plainPeer, err := st.PeerByAddress(ctx, netip.MustParseAddr(plain.Address))
	if err != nil {
		t.Fatal(err)
	}
	var inv api.CreateTokenResponse
	signedDo("POST", api.PathTokens, api.CreateTokenRequest{Groups: []string{"printers"}, Approve: true, TTLSeconds: 600}, &inv)
	printer, _ := enroll(t, inv.Token, "printer-1")
	signRights()
	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{
		"device " + gw.PublicKey.String() + " changed (signed by ",
		"route office added (signed by ",
		"route office removed (signed by ",
		"person " + self.User + " changed (signed by ",
		"device " + gw.PublicKey.String() + " removed (signed by ",
		"invitation ",
		"device " + printer.key.PublicKey().String() + " added (signed by the invitation ",
		"device " + plainPeer.PublicKey.String() + " added (signed by " + self.User + " on ",
	} {
		if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, want) }) {
			t.Errorf("no %q in\n%s", want, strings.Join(logs, "\n"))
		}
	}
}
