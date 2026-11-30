package cosign

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/id/idtest"
	"entowire.com/ento/internal/signed"
)

// proofBy is a's assertion of st, as the device's own sign-in page gets it.
func proofBy(a *idtest.Authenticator, st api.SessionStatement) api.SessionProof {
	got := a.Get(map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(api.SessionChallenge(st))})
	r := got["response"].(map[string]any)
	return api.SessionProof{Statement: st, Credential: got["rawId"].(string), ClientDataJSON: r["clientDataJSON"].(string),
		AuthenticatorData: r["authenticatorData"].(string), Signature: r["signature"].(string)}
}

func TestVerifyAssertion(t *testing.T) {
	a := idtest.New(t, "id.example.net")
	key := api.PasskeyKey{ID: base64.RawURLEncoding.EncodeToString(a.CredentialID()),
		Key: base64.RawURLEncoding.EncodeToString(a.COSEKey()), RPID: "id.example.net"}
	st := api.SessionStatement{Network: "example.net", Device: "devicekey", Nonce: "n1", Time: 1}
	verifyAssertion := func(p api.SessionProof, k api.PasskeyKey) error {
		return VerifyAssertion(api.SessionChallenge(p.Statement), proofAssertion(p), k)
	}
	if err := verifyAssertion(proofBy(a, st), key); err != nil {
		t.Fatalf("the passkey's assertion: %v", err)
	}
	a.Origin = "https://id.example.net:4443" // the device's own sign-in page
	if err := verifyAssertion(proofBy(a, st), key); err != nil {
		t.Fatalf("from the device sign-in's origin: %v", err)
	}
	other := proofBy(a, st)
	other.Statement.Device = "anotherdevice"
	if verifyAssertion(other, key) == nil {
		t.Fatal("an assertion of another statement verifies")
	}
	a.Origin = "https://evil.example.com"
	if verifyAssertion(proofBy(a, st), key) == nil {
		t.Fatal("an assertion from another origin verifies")
	}
	a.Origin, a.NoUV = "https://id.example.net", true
	if verifyAssertion(proofBy(a, st), key) == nil {
		t.Fatal("an assertion without the person verified verifies")
	}
	a.NoUV = false
	b := idtest.New(t, "id.example.net")
	if verifyAssertion(proofBy(b, st), key) == nil {
		t.Fatal("another passkey's assertion verifies")
	}
}

func TestPeopleChanges(t *testing.T) {
	pk := api.PasskeyKey{ID: "c1", Key: "k1", RPID: "id.example.net"}
	pk2 := api.PasskeyKey{ID: "c2", Key: "k2", RPID: "id.example.net"}
	person := func(groups []string, pks ...api.PasskeyKey) []byte {
		b, _ := json.Marshal(api.PersonLeaf{Subject: "ann", Email: "ann@example.com", Groups: groups, Passkeys: pks})
		return b
	}
	for _, c := range []struct {
		name          string
		before, after []byte
		what, want    string
	}{
		{"a person without keys", nil, person([]string{"admins"}), "added", NeedsNothing},
		{"a person with a passkey", nil, person(nil, pk), "added", NeedsAdmin},
		{"a passkey gone", person(nil, pk, pk2), person(nil, pk), "changed", NeedsNothing},
		{"a passkey added", person(nil, pk), person(nil, pk, pk2), "changed", NeedsSetup},
		{"groups changed", person(nil, pk), person([]string{"admins"}, pk), "changed", NeedsAdmin},
		{"groups and a passkey", person(nil), person([]string{"admins"}, pk), "changed", NeedsAdmin},
	} {
		if got := needsOf(signed.KindPerson, c.what, c.before, c.after); got != c.want {
			t.Errorf("%s: needs %q, want %q", c.name, got, c.want)
		}
	}
	sess := func(person string, groups ...string) []byte {
		b, _ := json.Marshal(api.SessionLeaf{Device: "d1", Person: person, Groups: groups})
		return b
	}
	if got := needsOf(signed.KindSession, "changed", sess("ann", "staff"), sess("ann", "admins")); got != NeedsGroups {
		t.Errorf("a session's groups: %q", got)
	}
	if got := needsOf(signed.KindSession, "changed", sess("ann"), sess("bo")); got != NeedsSignIn {
		t.Errorf("another person on the device: %q", got)
	}
	now := map[string]signed.Leaf{"person ann": {Kind: signed.KindPerson, Body: person([]string{"admins", "staff"}, pk)}}
	if personGroups(sess("ann", "staff", "admins"), now) == "" {
		t.Error("the person's groups, in another order")
	}
	if personGroups(sess("ann", "admins", "ops"), now) != "" {
		t.Error("a group the person does not have")
	}

	// A passkey added counts with a setup link signed for that person, not another's.
	s := &Server{network: "example.net", logf: t.Logf}
	ch := []Change{{ID: "person ann", Body: person(nil, pk, pk2), What: "person ann changed", Needs: NeedsSetup}}
	s.leaves = map[string]signed.Leaf{}
	setup := func(email string) api.SignedChange {
		return api.SignedChange{Change: api.Change{Network: "example.net", Time: time.Now().Unix(), Nonce: email,
			Ops: []api.ChangeOp{api.NewChangeOp(api.ChangeSet, signed.KindSetup, api.SetupOp{Email: email, TTL: 3600})}}}
	}
	// Without a valid signature, nothing counts: checkChange refuses it before its ops are read.
	s.signedBy(ch, []api.SignedChange{setup("ann@example.com")}, time.Now())
	if ch[0].SignedBy != "" {
		t.Fatalf("an unsigned setup link counts: %q", ch[0].SignedBy)
	}
}

// TestReopened: a session a passkey proved, ended and back without a new proof, counts within a
// week of that sign-in (a sign-in approval reopens it); another person's does not.
func TestReopened(t *testing.T) {
	s, err := Open(t.TempDir(), "example.net", t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	a := idtest.New(t, "id.example.net")
	pk := api.PasskeyKey{ID: base64.RawURLEncoding.EncodeToString(a.CredentialID()),
		Key: base64.RawURLEncoding.EncodeToString(a.COSEKey()), RPID: "id.example.net"}
	person := leaf(t, signed.KindPerson, api.PersonLeaf{Subject: "ann", Passkeys: []api.PasskeyKey{pk}})
	device := leaf(t, signed.KindDevice, api.DeviceLeaf{Key: "d1", Address: "100.64.1.1"})
	session := leaf(t, signed.KindSession, api.SessionLeaf{Device: "d1", Person: "ann"})
	other := leaf(t, signed.KindSession, api.SessionLeaf{Device: "d1", Person: "bo"})
	whose := func(p Proposal) string {
		t.Helper()
		ans, err := s.Sign(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range ans.Changes {
			if c.Needs == NeedsSignIn {
				return c.SignedBy
			}
		}
		return "no session change"
	}
	s.Sign(proposal(1, person, device))
	st := api.SessionStatement{Network: "example.net", Device: "d1", Nonce: "n1", Time: time.Now().Unix()}
	p2 := proposal(2, person, device, session)
	p2.Sessions = []api.SessionProof{proofBy(a, st)}
	if by := whose(p2); !strings.Contains(by, "ann's passkey") {
		t.Fatalf("the sign-in: %q", by)
	}
	s.Sign(proposal(3, person, device))
	if by := whose(proposal(4, person, device, session)); !strings.Contains(by, "reopened") {
		t.Fatalf("reopened: %q", by)
	}
	s.Sign(proposal(5, person, device))
	if by := whose(proposal(6, person, device, other)); by != "" {
		t.Fatalf("another person, without a proof: %q", by)
	}
}
