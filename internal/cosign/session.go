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
		if i < 0 || verifyAssertion(p, person.Passkeys[i]) != nil {
			continue
		}
		if s.used == nil {
			s.used = map[string]time.Time{}
		}
		s.used[st.Nonce] = now
		return sess.Person + "'s passkey"
	}
	return ""
}

// verifyAssertion checks that p's assertion is the passkey k's of p's statement: a WebAuthn
// "webauthn.get" whose challenge is the statement's, from one of the identity provider's origins
// (its name, on 443 or the device sign-in's port), the person present and verified.
func verifyAssertion(p api.SessionProof, k api.PasskeyKey) error {
	dec := base64.RawURLEncoding.DecodeString
	cd, err1 := dec(p.ClientDataJSON)
	ad, err2 := dec(p.AuthenticatorData)
	sig, err3 := dec(p.Signature)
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
	challenge, err := dec(c.Challenge)
	switch {
	case err != nil || c.Type != "webauthn.get" || !bytes.Equal(challenge, api.SessionChallenge(p.Statement)):
		return errors.New("not an assertion of this statement")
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
