package cosign

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

func leaf(t *testing.T, kind string, v any) signed.Leaf {
	t.Helper()
	l, err := signed.KeyedLeaf([]byte("salt key"), kind, v)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func proposal(count uint64, leaves ...signed.Leaf) Proposal {
	return Proposal{Statement: signed.Statement{Network: "example.net", Count: count, Root: signed.NewTree(leaves).Root()}, Leaves: leaves}
}

func TestSign(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "example.net", t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, keyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the key: %v %v", fi, err)
	}
	keys := []string{s.PublicKey()}
	laptop := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: "k1", Address: "100.64.1.1", Groups: []string{"device:laptops"}, Approved: true})
	rule := leaf(t, signed.KindRule, api.RightsRule{Source: "device:laptops", Destination: "device:servers", Ports: []string{"tcp/22"}})
	p1 := proposal(1, laptop, rule)
	a, err := s.Sign(p1)
	if err != nil || signed.Verify(signed.Signed{Statement: p1.Statement, Signatures: []signed.Signature{a.Signature}}, "example.net", keys, nil) != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(a.Changes) != 0 {
		t.Fatalf("the first rights: changes %v", a.Changes)
	}
	if _, err := s.Sign(p1); err != nil {
		t.Fatalf("the same proposal again: %v", err)
	}
	if _, err := s.Sign(proposal(1, laptop)); !errors.Is(err, ErrFork) {
		t.Fatalf("a fork: %v", err)
	}
	other := p1
	other.Statement.Network = "other.net"
	if _, err := s.Sign(other); !errors.Is(err, ErrNetwork) {
		t.Fatalf("another network: %v", err)
	}
	lying := proposal(2, laptop, rule)
	lying.Leaves = lying.Leaves[:1]
	if _, err := s.Sign(lying); !errors.Is(err, ErrLeaves) {
		t.Fatalf("leaves that do not make the root: %v", err)
	}
	// What changed, and who will have to sign it.
	moved := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: "k1", Address: "100.64.1.1", Groups: []string{"device:admin"}, Approved: true})
	session := leaf(t, signed.KindSession, api.SessionLeaf{Device: "k1", Person: "ann", Groups: []string{"engineers"}})
	phone := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: "k2", Address: "100.64.1.2", Approved: true})
	a, err = s.Sign(proposal(3, moved, session, phone))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"device k1 changed: " + NeedsAdmin,
		"device k2 added: " + NeedsInvitation,
		`rule {"source":"device:laptops","destination":"device:servers","ports":["tcp/22"]} removed: ` + NeedsAdmin,
		"session k1 added: " + NeedsSignIn,
	}
	if got := whats(a.Changes); !slices.Equal(got, want) {
		t.Fatalf("changes\n%v\nwant\n%v", got, want)
	}
	// Started again: the same key, what it signed last and its leaves.
	s2, err := Open(dir, "example.net", t.Logf)
	if err != nil || s2.PublicKey() != s.PublicKey() {
		t.Fatalf("reopened: %v", err)
	}
	if _, err := s2.Sign(proposal(2, laptop)); !errors.Is(err, ErrOlder) {
		t.Fatalf("older after a restart: %v", err)
	}
	a, err = s2.Sign(proposal(4, moved, phone))
	if err != nil || !slices.Equal(whats(a.Changes), []string{"session k1 removed: " + NeedsSessionEnd}) {
		t.Fatalf("after a restart: %v %v", a.Changes, err)
	}
}

func TestCollect(t *testing.T) {
	var urls, keys []string
	for i := range 3 {
		s, err := Open(t.TempDir(), "example.net", t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, s.PublicKey())
		if i == 2 {
			continue // down: its URL answers nothing
		}
		srv := httptest.NewServer(s.Handler())
		t.Cleanup(srv.Close)
		urls = append(urls, srv.URL)
	}
	urls = append(urls, "http://127.0.0.1:1")
	p := proposal(1, leaf(t, signed.KindRule, api.RightsRule{Source: "*", Destination: "*"}))
	answers, errs := Collect(context.Background(), http.DefaultClient, urls, p)
	if len(answers) != 2 || len(errs) != 1 {
		t.Fatalf("%d answers, %v", len(answers), errs)
	}
	sigs := []signed.Signature{answers[0].Signature, answers[1].Signature}
	if err := signed.Verify(signed.Signed{Statement: p.Statement, Signatures: sigs}, "example.net", keys, nil); err != nil {
		t.Fatalf("two of three: %v", err)
	}
}

func whats(ch []Change) []string {
	var out []string
	for _, c := range ch {
		out = append(out, c.What+": "+c.Needs)
	}
	return out
}

// TestCatchUp: a co-signer that was down while the others signed takes the rights a majority of
// them signed as its own before it checks what changed since.
func TestCatchUp(t *testing.T) {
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
	rule := func(port string) signed.Leaf {
		return leaf(t, signed.KindRule, api.RightsRule{Source: "*", Destination: "*", Ports: []string{port}})
	}
	sign := func(p Proposal, who ...*Server) (signed.Signed, [][]Change) {
		out := signed.Signed{Statement: p.Statement}
		var ch [][]Change
		for _, s := range who {
			a, err := s.Sign(p)
			if err != nil {
				t.Fatal(err)
			}
			out.Signatures = append(out.Signatures, a.Signature)
			ch = append(ch, a.Changes)
		}
		return out, ch
	}
	p1 := proposal(1, rule("tcp/1"))
	sign(p1, cs...)
	p2 := proposal(2, rule("tcp/1"), rule("tcp/2"))
	s2, _ := sign(p2, cs[0], cs[2]) // cs[1] is down
	p3 := proposal(3, rule("tcp/1"), rule("tcp/2"), rule("tcp/3"))
	p3.Base = &Base{Signed: s2, Leaves: p2.Leaves}
	_, ch := sign(p3, cs[1])
	if len(ch[0]) != 1 || !strings.Contains(ch[0][0].What, "tcp/3") {
		t.Fatalf("after catching up, only rights 3's change: %v", whats(ch[0]))
	}
	// Rights signed by one co-signer alone are no base.
	p4 := proposal(4, rule("tcp/4"))
	s4, _ := sign(p4, cs[0])
	p5 := proposal(5, rule("tcp/4"), rule("tcp/5"))
	p5.Base = &Base{Signed: s4, Leaves: p4.Leaves}
	_, ch = sign(p5, cs[1])
	if len(ch[0]) == 1 {
		t.Fatalf("caught up with rights one co-signer signed: %v", whats(ch[0]))
	}
}

// TestEnforce: an enforcing co-signer refuses rights in which a change is not signed, and signs
// those whose changes need nothing; it keeps the rights it signed last.
func TestEnforce(t *testing.T) {
	s, err := Open(t.TempDir(), "example.net", t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	s.Enforce(true)
	r1 := leaf(t, signed.KindRule, api.RightsRule{Source: "*", Destination: "*", Ports: []string{"tcp/1"}})
	inv := leaf(t, signed.KindInvite, api.InvitationLeaf{Key: "i1", Expires: 9e9})
	if _, err := s.Sign(proposal(1, r1, inv)); err != nil {
		t.Fatalf("the first rights: %v", err)
	}
	r2 := leaf(t, signed.KindRule, api.RightsRule{Source: "*", Destination: "*", Ports: []string{"tcp/2"}})
	if _, err := s.Sign(proposal(2, r1, inv, r2)); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an unsigned rule: %v", err)
	}
	if _, err := s.Sign(proposal(2, r1)); err != nil {
		t.Fatalf("an invitation gone needs nothing: %v", err)
	}
}
