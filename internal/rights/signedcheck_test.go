package rights

import (
	"crypto/ed25519"
	"testing"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// TestSignedRightsUnknownKind: a leaf of a kind a later version added is skipped, not a problem
// (0.70 agents said "an unreadable leaf: unknown kind" of 0.71's network leaf).
func TestSignedRightsUnknownKind(t *testing.T) {
	self, err := signed.NewLeaf(signed.KindDevice, api.DeviceLeaf{Key: "k1", Address: "100.64.1.1", Approved: true})
	if err != nil {
		t.Fatal(err)
	}
	later, err := signed.NewLeaf("later", map[string]bool{"anything": true})
	if err != nil {
		t.Fatal(err)
	}
	leaves := []signed.Leaf{self, later}
	tree := signed.NewTree(leaves)
	st := signed.Statement{Network: "example.net", Count: 1, Root: tree.Root()}
	sr := &api.SignedRights{Signed: signed.Signed{Statement: st}, Leaves: leaves}
	for range 3 {
		_, key, _ := ed25519.GenerateKey(nil)
		sig := signed.Sign(st, key)
		sr.Signed.Signatures = append(sr.Signed.Signatures, sig)
		sr.Keys = append(sr.Keys, sig.Key)
	}
	for _, l := range leaves {
		proof, ok := tree.Prove(l)
		if !ok {
			t.Fatal("no proof")
		}
		sr.Proofs = append(sr.Proofs, proof)
	}
	nm := api.NetMap{Signed: sr}
	nm.Self.Address = "100.64.1.1"
	got, _, _, problems, err := SignedRights(nm, nil)
	if err != nil || len(problems) != 0 || !got.Self.MachineApproved {
		t.Fatalf("problems %v, err %v, self %+v", problems, err, got.Self)
	}
}
