// Package signed is the form of a network's signed rights (constitution 8.3, 8.4): each right is a
// leaf, the leaves make a Merkle tree, and the network's co-signers sign its root with a count that
// only goes up. A device receives only its own leaves, each with proof that it belongs to the signed
// root, so that it learns nothing of the others: every leaf carries a salt, and its hash says
// nothing of what it holds without it.
//
// Hashes are SHA-256: a leaf's is H(0x00 || salt || kind || 0x00 || body), an inner node's
// H(0x01 || left || right), as RFC 6962 keeps the two apart; the leaves are ordered by their hash,
// and a level with an odd number of nodes carries its last one up as it is. A root is signed with
// Ed25519 over a statement under its own label, so that no signature serves another purpose.
package signed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Kinds of leaves.
const (
	KindDevice  = "device"
	KindSession = "session"
	KindPosture = "posture"
	KindRule    = "rule"
	KindRoute   = "route"
	KindPerson  = "person"
	KindInvite  = "invitation"
	KindSetup   = "setup"    // an op only (api.SetupOp): no leaf
	KindRoles   = "roles"    // the network's role groups (api.RolesLeaf): one leaf
	KindName    = "name"     // a DNS record (api.NameLeaf)
	KindZone    = "zone"     // a zone forwarded to name servers (api.ZoneLeaf)
	KindPlain   = "plain"    // an op only (api.PlainOp): a plain WireGuard peer added
	KindNetwork = "network"  // the network's settings (api.NetworkLeaf): one leaf
	KindNode    = "cosigner" // a co-signer as a node of the network (api.CosignerNode, 8.6)
)

// SaltSize is the size of a leaf's salt.
const SaltSize = 16

// Leaf is one right: what kind it is, its body (canonical JSON) and its salt.
type Leaf struct {
	Kind string          `json:"kind"`
	Salt []byte          `json:"salt"`
	Body json.RawMessage `json:"body"`
}

// NewLeaf makes a leaf of v (marshalled as JSON: a struct's fields in their order, a map's keys
// sorted) with a new random salt.
func NewLeaf(kind string, v any) (Leaf, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return Leaf{}, err
	}
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return Leaf{}, err
	}
	return Leaf{Kind: kind, Salt: salt, Body: b}, nil
}

// KeyedLeaf makes a leaf of v whose salt is derived from saltKey and the leaf itself (HMAC-SHA-256),
// so that whoever holds saltKey makes the same leaf of the same right, and no one else can tell
// what a leaf holds from its hash.
func KeyedLeaf(saltKey []byte, kind string, v any) (Leaf, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return Leaf{}, err
	}
	m := hmac.New(sha256.New, saltKey)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(b)
	return Leaf{Kind: kind, Salt: m.Sum(nil)[:SaltSize], Body: b}, nil
}

// Hash is a SHA-256 hash, base64 in JSON.
type Hash [32]byte

func (h Hash) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(h[:])), nil
}

func (h *Hash) UnmarshalText(b []byte) error {
	raw, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil || len(raw) != len(h) {
		return errors.New("a hash is 32 bytes, base64")
	}
	copy(h[:], raw)
	return nil
}

// Hash is a leaf's hash.
func (l Leaf) Hash() Hash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(l.Salt)
	h.Write([]byte(l.Kind))
	h.Write([]byte{0})
	h.Write(l.Body)
	var out Hash
	h.Sum(out[:0])
	return out
}

func inner(a, b Hash) Hash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(a[:])
	h.Write(b[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// Tree is the Merkle tree of a set of leaves.
type Tree struct {
	levels [][]Hash // levels[0]: the leaves' hashes, in order; the last level: the root
}

// NewTree builds the tree of leaves (two equal leaves are one).
func NewTree(leaves []Leaf) *Tree {
	hashes := make([]Hash, len(leaves))
	for i, l := range leaves {
		hashes[i] = l.Hash()
	}
	slices.SortFunc(hashes, func(a, b Hash) int { return bytes.Compare(a[:], b[:]) })
	hashes = slices.Compact(hashes)
	t := &Tree{levels: [][]Hash{hashes}}
	for level := hashes; len(level) > 1; {
		next := make([]Hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
			} else {
				next = append(next, inner(level[i], level[i+1]))
			}
		}
		t.levels = append(t.levels, next)
		level = next
	}
	return t
}

// emptyRoot is the root of a tree without leaves.
var emptyRoot = Hash(sha256.Sum256(nil))

// Root is the tree's root.
func (t *Tree) Root() Hash {
	top := t.levels[len(t.levels)-1]
	if len(top) == 0 {
		return emptyRoot
	}
	return top[0]
}

// Step is one node of a proof: the sibling's hash, and whether it is on the left.
type Step struct {
	Hash Hash `json:"hash"`
	Left bool `json:"left,omitempty"`
}

// Prove returns the proof that leaf belongs to the tree (ok false: it does not).
func (t *Tree) Prove(leaf Leaf) ([]Step, bool) {
	h := leaf.Hash()
	i, found := slices.BinarySearchFunc(t.levels[0], h, func(a, b Hash) int { return bytes.Compare(a[:], b[:]) })
	if !found {
		return nil, false
	}
	var proof []Step
	for _, level := range t.levels[:len(t.levels)-1] {
		switch {
		case i%2 == 1:
			proof = append(proof, Step{Hash: level[i-1], Left: true})
		case i+1 < len(level):
			proof = append(proof, Step{Hash: level[i+1]})
		}
		i /= 2
	}
	return proof, true
}

// Belongs reports whether proof shows that leaf belongs to the tree whose root is root.
func Belongs(leaf Leaf, proof []Step, root Hash) bool {
	h := leaf.Hash()
	for _, s := range proof {
		if s.Left {
			h = inner(s.Hash, h)
		} else {
			h = inner(h, s.Hash)
		}
	}
	return h == root
}

// Statement is what the co-signers sign: the network, the count of its signed rights (it only goes
// up), and the root of their tree.
type Statement struct {
	Network string `json:"network"`
	Count   uint64 `json:"count"`
	Root    Hash   `json:"root"`
}

// label is put before every statement signed: a signature of anything else is never one of these.
const label = "ento signed rights v1\x00"

func (s Statement) message() []byte {
	b, _ := json.Marshal(s) // a struct of strings, numbers and an array: never fails
	return append([]byte(label), b...)
}

// Signature is a co-signer's signature of a statement: its key (Ed25519, base64) and the signature.
type Signature struct {
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}

// Sign signs s with a co-signer's key.
func Sign(s Statement, key ed25519.PrivateKey) Signature {
	pub := key.Public().(ed25519.PublicKey)
	return Signature{Key: base64.StdEncoding.EncodeToString(pub), Sig: ed25519.Sign(key, s.message())}
}

// Signed is a statement with its co-signers' signatures.
type Signed struct {
	Statement  Statement   `json:"statement"`
	Signatures []Signature `json:"signatures"`
}

// Errors of Verify.
var (
	ErrTooFew = errors.New("not signed by a majority of the network's co-signers")
	ErrOlder  = errors.New("older than rights already seen")
	ErrFork   = errors.New("two different signed rights with the same count")
)

// Majority is how many of n co-signers make a majority.
func Majority(n int) int { return n/2 + 1 }

// Verify checks that s is signed for network by a majority of keys (the network's co-signers',
// Ed25519, base64; constitution 8.7), and that it is not older than last (the newest the device has
// seen; nil: none), nor another with last's count. A signature by any other key, or one that does
// not verify, counts for nothing; a key counts once.
func Verify(s Signed, network string, keys []string, last *Statement) error {
	if s.Statement.Network != network {
		return fmt.Errorf("signed for another network (%q)", s.Statement.Network)
	}
	msg := s.Statement.message()
	valid := map[string]bool{}
	for _, sig := range s.Signatures {
		if !slices.Contains(keys, sig.Key) || valid[sig.Key] {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(sig.Key)
		if err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), msg, sig.Sig) {
			valid[sig.Key] = true
		}
	}
	if len(keys) == 0 || len(valid) < Majority(len(keys)) {
		return fmt.Errorf("%w: %d of %d", ErrTooFew, len(valid), len(keys))
	}
	if last != nil {
		switch {
		case s.Statement.Count < last.Count:
			return ErrOlder
		case s.Statement.Count == last.Count && s.Statement.Root != last.Root:
			return ErrFork
		}
	}
	return nil
}

// Freshness (0.72; constitution 8.6): every few minutes each co-signer signs, with the time, that the
// rights of a statement are still the newest it signed. A device that holds those rights knows
// from a majority of such signatures, delivered by the control nodes, that nothing newer was
// signed before the oldest of them: the control nodes cannot keep newer rights from it for longer
// than its network's interval without the device seeing it.

// freshLabel is put before every freshness signed.
const freshLabel = "ento signed rights fresh v1\x00"

// Fresh is a co-signer's signature that the rights of a statement were the newest it signed at
// Time (Unix seconds).
type Fresh struct {
	Key  string `json:"key"`
	Time int64  `json:"time"`
	Sig  []byte `json:"sig"`
}

func freshMessage(s Statement, t int64) []byte {
	b, _ := json.Marshal(struct {
		Statement
		Time int64 `json:"time"`
	}{s, t})
	return append([]byte(freshLabel), b...)
}

// SignFresh signs that s is the newest statement signed with key, at t.
func SignFresh(s Statement, t time.Time, key ed25519.PrivateKey) Fresh {
	pub := key.Public().(ed25519.PublicKey)
	sec := t.Unix()
	return Fresh{Key: base64.StdEncoding.EncodeToString(pub), Time: sec, Sig: ed25519.Sign(key, freshMessage(s, sec))}
}

// FreshSince is until when a majority of keys said s was the newest they signed: the time of the
// majority's oldest signature among each key's newest valid one (zero: no majority). A signature
// by any other key, or one that does not verify, counts for nothing.
func FreshSince(s Statement, sigs []Fresh, keys []string) time.Time {
	newest := map[string]int64{}
	for _, f := range sigs {
		if !slices.Contains(keys, f.Key) || f.Time <= newest[f.Key] {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(f.Key)
		if err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), freshMessage(s, f.Time), f.Sig) {
			newest[f.Key] = f.Time
		}
	}
	need := Majority(len(keys))
	if len(keys) == 0 || len(newest) < need {
		return time.Time{}
	}
	times := slices.Collect(maps.Values(newest))
	slices.Sort(times)
	slices.Reverse(times)
	return time.Unix(times[need-1], 0)
}
