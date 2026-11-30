package signed

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// TestFreshSince: until when a majority said the rights were the newest: each key's newest valid
// signature counts once, the majority's oldest of them is the answer.
func TestFreshSince(t *testing.T) {
	st := Statement{Network: "example.net", Count: 3}
	var keys []string
	var privs []ed25519.PrivateKey
	for range 3 {
		_, k, _ := ed25519.GenerateKey(nil)
		privs = append(privs, k)
		keys = append(keys, Sign(st, k).Key)
	}
	t0 := time.Unix(1_800_000_000, 0)
	sigs := []Fresh{SignFresh(st, t0, privs[0]), SignFresh(st, t0.Add(time.Minute), privs[0])}
	if got := FreshSince(st, sigs, keys); !got.IsZero() {
		t.Fatalf("one co-signer alone: %v", got)
	}
	sigs = append(sigs, SignFresh(st, t0.Add(-time.Hour), privs[1]))
	if got := FreshSince(st, sigs, keys); !got.Equal(t0.Add(-time.Hour)) {
		t.Fatalf("two: %v", got)
	}
	sigs = append(sigs, SignFresh(st, t0.Add(2*time.Minute), privs[2]))
	if got := FreshSince(st, sigs, keys); !got.Equal(t0.Add(time.Minute)) {
		t.Fatalf("three: the second newest: %v", got)
	}
	other := st
	other.Count = 4
	if got := FreshSince(other, sigs, keys); !got.IsZero() {
		t.Fatalf("another statement: %v", got)
	}
	forged := SignFresh(st, t0.Add(time.Hour), privs[1])
	forged.Time++
	if got := FreshSince(st, append(sigs, forged), keys); !got.Equal(t0.Add(time.Minute)) {
		t.Fatalf("a signature that does not verify: %v", got)
	}
}
