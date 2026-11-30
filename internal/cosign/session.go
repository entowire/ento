package cosign

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/signed"
)

// Sign-ins (0.69; constitution 8.4): a session added or changed counts only when the person's
// passkey signed the sign-in's statement for that device (api.SessionProof), as WebAuthn signs:
// the co-signer checks the assertion itself against the person's passkeys in the rights it signed
// last, for their identity provider's origins, with the person verified.

// sessionBy says whose passkey signed the session leaf body (s locked): "" when no proof of
// proofs does, valid and recent, with a nonce not used. The nonce of the proof that does is kept.
func (s *Server) sessionBy(body []byte, proofs []api.SessionProof, now time.Time) string {
	var sess api.SessionLeaf
	var person api.PersonLeaf
	if json.Unmarshal(body, &sess) != nil || !leafOf(s.leaves, signed.KindPerson+" "+sess.Person, &person) {
		return ""
	}
	for _, p := range proofs {
		st := p.Statement
		at := time.Unix(st.Time, 0)
		if st.Network != s.network || st.Device != sess.Device || st.Nonce == "" || !s.used[st.Nonce].IsZero() ||
			at.Before(now.Add(-changeLife)) || at.After(now.Add(time.Minute)) {
			continue
		}
		i := slices.IndexFunc(person.Passkeys, func(k api.PasskeyKey) bool { return k.ID == p.Credential })
		if i < 0 || VerifyAssertion(api.SessionChallenge(st), proofAssertion(p), person.Passkeys[i]) != nil {
			continue
		}
		if s.used == nil {
			s.used = map[string]time.Time{}
		}
		s.used[st.Nonce] = now
		if s.proven == nil {
			s.proven = map[string]time.Time{}
		}
		s.proven[sess.Device+" "+sess.Person] = now
		return sess.Person + "'s passkey"
	}
	return ""
}

// proofAssertion is a sign-in's proof's assertion.
func proofAssertion(p api.SessionProof) api.PasskeyAssertion {
	return api.PasskeyAssertion{Credential: p.Credential, ClientDataJSON: p.ClientDataJSON, AuthenticatorData: p.AuthenticatorData,
		Signature: p.Signature}
}

// VerifyAssertion checks that a is the passkey k's assertion of challenge: a WebAuthn
// "webauthn.get" whose challenge it is, from one of the identity provider's origins (its name, on
// 443 or the device sign-in's port), the person present and verified.
func VerifyAssertion(challenge []byte, a api.PasskeyAssertion, k api.PasskeyKey) error {
	dec := base64.RawURLEncoding.DecodeString
	cd, err1 := dec(a.ClientDataJSON)
	ad, err2 := dec(a.AuthenticatorData)
	sig, err3 := dec(a.Signature)
	key, err4 := dec(k.Key)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return err
	}
	var c struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(cd, &c); err != nil {
		return err
	}
	got, err := dec(c.Challenge)
	switch {
	case err != nil || c.Type != "webauthn.get" || !bytes.Equal(got, challenge):
		return errors.New("not an assertion of this challenge")
	case c.Origin != "https://"+k.RPID && c.Origin != "https://"+k.RPID+":4443":
		return errors.New("from another origin")
	case len(ad) < 37:
		return errors.New("short authenticator data")
	}
	rp := sha256.Sum256([]byte(k.RPID))
	if !bytes.Equal(ad[:32], rp[:]) {
		return errors.New("for another relying party")
	}
	if flags := ad[32]; flags&0x01 == 0 || flags&0x04 == 0 {
		return errors.New("the person was not verified")
	}
	pub, err := webauthncose.ParsePublicKey(key)
	if err != nil {
		return err
	}
	h := sha256.Sum256(cd)
	ok, err := webauthncose.VerifySignature(pub, append(slices.Clone(ad), h[:]...), sig)
	if err != nil || !ok {
		return errors.New("the signature does not verify")
	}
	return nil
}

// reopened says whether a session comes back within reopenWithin of a sign-in of that person on
// that device that a passkey proved (a sign-in approval reopens it, store.PersonReopen): "" when it
// does not.
func (s *Server) reopened(body []byte, now time.Time) string {
	var sess api.SessionLeaf
	if json.Unmarshal(body, &sess) != nil {
		return ""
	}
	at, ok := s.proven[sess.Device+" "+sess.Person]
	if !ok || now.Sub(at) > reopenWithin {
		return ""
	}
	return "a sign-in " + sess.Person + "'s passkey proved on " + at.UTC().Format("2006-01-02 15:04") + " (reopened)"
}
