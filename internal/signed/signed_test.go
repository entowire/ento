package signed

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func leaves(t *testing.T, n int) []Leaf {
	t.Helper()
	var out []Leaf
	for i := range n {
		l, err := NewLeaf(KindRule, map[string]any{"source": fmt.Sprintf("device:g%d", i), "ports": []string{"all"}})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	return out
}

func TestProofs(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 5, 8, 13} {
		ls := leaves(t, n)
		tree := NewTree(ls)
		for i, l := range ls {
			proof, ok := tree.Prove(l)
			if !ok || !Belongs(l, proof, tree.Root()) {
				t.Fatalf("%d leaves: leaf %d does not prove", n, i)
			}
			// Through JSON, as a device receives it.
			b, _ := json.Marshal(proof)
			var back []Step
			if err := json.Unmarshal(b, &back); err != nil || !Belongs(l, back, tree.Root()) {
				t.Fatalf("%d leaves: leaf %d does not prove after JSON: %v", n, i, err)
			}
			changed := l
			changed.Body = json.RawMessage(`{"source":"*","ports":["all"]}`)
			if Belongs(changed, proof, tree.Root()) {
				t.Fatalf("%d leaves: a changed leaf proves", n)
			}
			resalted := l
			resalted.Salt = make([]byte, SaltSize)
			if Belongs(resalted, proof, tree.Root()) {
				t.Fatalf("%d leaves: a leaf with another salt proves", n)
			}
		}
		outside := leaves(t, 1)[0]
		if _, ok := tree.Prove(outside); ok {
			t.Fatalf("%d leaves: a leaf outside the tree has a proof", n)
		}
	}
	// The same leaves in another order: the same root.
	ls := leaves(t, 6)
	a := NewTree(ls).Root()
	ls[0], ls[5] = ls[5], ls[0]
	if NewTree(ls).Root() != a {
		t.Fatal("the root depends on the leaves' order")
	}
}

func TestVerify(t *testing.T) {
	var keys []string
	var privs []ed25519.PrivateKey
	for range 3 {
		pub, key, _ := ed25519.GenerateKey(nil)
		keys, privs = append(keys, base64.StdEncoding.EncodeToString(pub)), append(privs, key)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	st := Statement{Network: "example.net", Count: 7, Root: NewTree(leaves(t, 3)).Root()}
	by := func(ks ...ed25519.PrivateKey) Signed {
		s := Signed{Statement: st}
		for _, k := range ks {
			s.Signatures = append(s.Signatures, Sign(st, k))
		}
		return s
	}
	s := by(privs[0], privs[2])
	if err := Verify(s, "example.net", keys, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	var back Signed
	if err := json.Unmarshal(b, &back); err != nil || Verify(back, "example.net", keys, nil) != nil {
		t.Fatalf("after JSON: %v", err)
	}
	if err := Verify(s, "other.net", keys, nil); err == nil {
		t.Fatal("another network's rights verify")
	}
	for name, few := range map[string]Signed{
		"one co-signer":      by(privs[1]),
		"the same one twice": by(privs[1], privs[1]),
		"one and a stranger": by(privs[1], other),
		"none":               by(),
	} {
		if err := Verify(few, "example.net", keys, nil); !errors.Is(err, ErrTooFew) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	forged := by(privs[0], privs[1])
	forged.Statement.Count = 8 // the signatures are of count 7
	if err := Verify(forged, "example.net", keys, nil); !errors.Is(err, ErrTooFew) {
		t.Fatalf("a changed count: %v", err)
	}
	newer := Statement{Network: "example.net", Count: 9, Root: st.Root}
	if err := Verify(s, "example.net", keys, &newer); !errors.Is(err, ErrOlder) {
		t.Fatalf("older: %v", err)
	}
	fork := Statement{Network: "example.net", Count: 7, Root: NewTree(leaves(t, 2)).Root()}
	if err := Verify(s, "example.net", keys, &fork); !errors.Is(err, ErrFork) {
		t.Fatalf("fork: %v", err)
	}
	if err := Verify(s, "example.net", keys, &st); err != nil {
		t.Fatalf("the same rights again: %v", err)
	}
	if Majority(1) != 1 || Majority(2) != 2 || Majority(3) != 2 || Majority(5) != 3 {
		t.Fatal("majority")
	}
}
