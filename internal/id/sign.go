package id

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"entowire.com/ento/internal/api"
)

// Changes signed with a passkey (0.70; constitution 8.4): the control nodes ask for one
// (StartChangeSign) for a change an administrator's ento prepared; the page that signs it is on the
// device's own sign-in (SignPath), which only the device the change names reaches, and shows what
// the change does; the passkey signs its challenge (api.ChangeChallenge) and nothing else, and only
// the person the change names can sign it. ChangeSigned gives the signature back.

// SignPath is the page that signs a change, on the device's own sign-in.
const SignPath = "/here/sign"

const (
	kindChange = "change" // "change:" + id: a change to sign, and its signature once it is
	changeLife = 15 * time.Minute
)

// changeSign is a change to sign: what it does, for the page, and its signature once it is signed.
type changeSign struct {
	Change api.Change            `json:"change"`
	Lines  []string              `json:"lines"`
	Signed *api.PasskeyAssertion `json:"signed,omitempty"`
}

// ErrNoDeviceSignIn: the control nodes have no device sign-in to sign changes on.
var ErrNoDeviceSignIn = errors.New("this network's devices do not sign in on their own page")

// StartChangeSign keeps change c, described by lines, for its person to sign with a passkey on its
// device's own page, and returns that page.
func (p *Provider) StartChangeSign(ctx context.Context, c api.Change, lines []string) (api.ChangeSignStart, error) {
	if !p.hereOn() {
		return api.ChangeSignStart{}, ErrNoDeviceSignIn
	}
	id := secret(18)
	if err := p.putState(ctx, "change:"+id, kindChange, c.Person, changeSign{Change: c, Lines: lines}, changeLife); err != nil {
		return api.ChangeSignStart{}, err
	}
	return api.ChangeSignStart{ID: id, URL: p.cfg.HereOrigin + SignPath + "?c=" + id}, nil
}

// ChangeSigned says whether the change id is signed: by its person (person: their subject), with
// the signed change once it is.
func (p *Provider) ChangeSigned(ctx context.Context, id, person string) (api.ChangeSignStatus, error) {
	var cs changeSign
	if _, err := p.getState(ctx, "change:"+id, false, &cs); err != nil || cs.Change.Person != person {
		return api.ChangeSignStatus{Done: true, Refused: "no such change to sign, or it expired"}, nil
	}
	if cs.Signed == nil {
		return api.ChangeSignStatus{}, nil
	}
	return api.ChangeSignStatus{Done: true, Signed: &api.SignedChange{Change: cs.Change, Passkey: cs.Signed}}, nil
}

// changeHere is the change id, if the device r comes from is the one it names.
func (p *Provider) changeHere(r *http.Request, id string) (changeSign, string) {
	var cs changeSign
	if !p.hereOn() {
		return cs, "Devices do not sign here."
	}
	if _, why := p.cfg.Here.HereDevice(r); why != "" {
		return cs, why
	}
	st, ok := p.cfg.Here.HereStatement(r)
	if _, err := p.getState(r.Context(), "change:"+id, false, &cs); err != nil {
		return cs, "This change expired, or was never asked for. Ask for it again."
	}
	if !ok || st.Device != cs.Change.Device {
		return cs, "Sign this change on the device that asks for it."
	}
	return cs, ""
}

// signPage shows a change to sign.
func (p *Provider) signPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("c")
	cs, why := p.changeHere(r, id)
	if why != "" {
		p.page(w, http.StatusForbidden, pageData{Mode: "error", Message: why})
		return
	}
	device, _ := p.cfg.Here.HereDevice(r)
	p.page(w, http.StatusOK, pageData{Mode: "sign", Device: device, Change: id, Lines: cs.Lines})
}

// signBegin starts the passkey's signature of a change: its challenge is the change's.
func (p *Provider) signBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Change string `json:"change"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !p.allow(r) {
		fail(w, http.StatusTooManyRequests, "Too many attempts. Wait a minute and try again.")
		return
	}
	cs, why := p.changeHere(r, in.Change)
	if why != "" {
		fail(w, http.StatusGone, why)
		return
	}
	assertion, session, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithChallenge(api.ChangeChallenge(cs.Change)))
	if err != nil {
		fail(w, http.StatusInternalServerError, "The signature could not start.")
		return
	}
	id := secret(24)
	if err := p.putState(r.Context(), "ceremony:"+id, kindCeremony, cs.Change.Person,
		ceremony{Purpose: "change", Person: cs.Change.Person, Change: in.Change, Session: *session}, ceremonyLifetime); err != nil {
		fail(w, http.StatusServiceUnavailable, "Try again in a moment.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony": id, "publicKey": assertion.Response})
}

// signFinish checks the passkey's signature of the change, by the person it names, and keeps it.
func (p *Provider) signFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var c ceremony
	if _, err := p.getState(r.Context(), "ceremony:"+in.Ceremony, true, &c); err != nil || c.Purpose != "change" {
		fail(w, http.StatusGone, "This signature has expired. Start again.")
		return
	}
	cs, why := p.changeHere(r, c.Change)
	if why != "" {
		fail(w, http.StatusGone, why)
		return
	}
	// signIn checks the assertion against the person's passkeys, and only theirs (c.Person).
	person, err := p.signIn(r.Context(), c, in.Credential)
	if err != nil {
		p.audit(r, "id_change_signed", "a change of "+cs.Change.Person+": "+err.Error(), "denied")
		fail(w, http.StatusForbidden, "This passkey cannot sign this change: it is not the person's who asked for it.")
		return
	}
	proof := sessionProof(api.SessionStatement{}, in.Credential)
	if proof == nil {
		fail(w, http.StatusBadRequest, "An unreadable signature.")
		return
	}
	cs.Signed = &api.PasskeyAssertion{Credential: proof.Credential, ClientDataJSON: proof.ClientDataJSON,
		AuthenticatorData: proof.AuthenticatorData, Signature: proof.Signature}
	if err := p.putState(r.Context(), "change:"+c.Change, kindChange, cs.Change.Person, cs, changeLife); err != nil {
		fail(w, http.StatusServiceUnavailable, "Try again in a moment.")
		return
	}
	p.audit(r, "id_change_signed", person.Email+" signed a change with a passkey", "ok")
	writeJSON(w, http.StatusOK, map[string]string{"done": "signed"})
}
