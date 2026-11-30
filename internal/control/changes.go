package control

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/cosign"
	"entowire.com/ento/internal/store"
)

// Changes of rights a person signs (0.69; constitution 8.4): a request that changes rights may be
// prepared first (api.HeaderChange), answered with the exact change, which the administrator's ento
// shows and signs with their SSH key; sent again with the signature (api.HeaderChangeSignature), it
// is made only if that signature is the person's, for this device, this network, these changes,
// now, and the signed change is kept (Store.AddSignedChange) before the change is made, so that the
// co-signers get it with the rights it changes. Without either header the change is made unsigned,
// as before: the co-signers say so, and refuse it once they check.

// changeLife is how long a signed change is good for, from its time.
const changeLife = 15 * time.Minute

// changeGate decides what happens to a request whose changes of rights are ops: it answers a
// prepared one and returns false; it checks and keeps a signed one, and returns whether to go on;
// an unsigned one goes on.
func (s *Server) changeGate(w http.ResponseWriter, r *http.Request, self store.Peer, ops []api.ChangeOp) bool {
	prepare := r.Header.Get(api.HeaderChange) == "prepare"
	sig := r.Header.Get(api.HeaderChangeSignature)
	if !prepare && sig == "" {
		return true
	}
	if len(ops) == 0 {
		if prepare { // nothing of the rights changes: nothing to sign; the request is made as it is
			writeJSON(w, http.StatusOK, api.ChangeToSign{})
			return false
		}
		return true
	}
	keys, err := s.personKeysOf(r, self.User)
	if err != nil {
		s.respondStoreErr(w, err)
		return false
	}
	if prepare {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return false
		}
		c := api.Change{Network: s.networkName(), Device: self.PublicKey.String(), Person: self.User, Ops: ops,
			Time: time.Now().Unix(), Nonce: base64.RawURLEncoding.EncodeToString(nonce)}
		writeJSON(w, http.StatusOK, api.ChangeToSign{Change: c, Keys: keys})
		return false
	}
	sc, err := s.checkSignedChange(r, sig, self, ops, time.Now())
	if err != nil {
		s.audit(r, &self, "change_signature", err.Error(), "denied")
		writeErr(w, http.StatusForbidden, "the change's signature: "+err.Error())
		return false
	}
	body, _ := json.Marshal(api.Kept{Change: &sc})
	if err := s.cfg.Store.AddSignedChange(r.Context(), time.Now(), body); err != nil {
		s.respondStoreErr(w, err)
		return false
	}
	return true
}

// sameDeviceLeaf reports whether a and b are the same device as the signed rights have it.
func sameDeviceLeaf(a, b store.Peer) bool {
	x, _ := json.Marshal(deviceLeaf(a, ""))
	y, _ := json.Marshal(deviceLeaf(b, ""))
	return string(x) == string(y)
}

// personKeysOf are the SSH keys of the person whose subject is sub.
func (s *Server) personKeysOf(r *http.Request, sub string) ([]string, error) {
	all, err := s.cfg.Store.PersonKeys(r.Context())
	if err != nil {
		return nil, err
	}
	keys := []string{}
	for _, k := range all {
		if sub != "" && k.Subject == sub {
			keys = append(keys, k.Key)
		}
	}
	return keys, nil
}

// checkSignedChange reads a signed change (api.HeaderChangeSignature) and checks it is this one,
// signed by one of keys.
func (s *Server) checkSignedChange(r *http.Request, header string, self store.Peer, ops []api.ChangeOp, now time.Time) (api.SignedChange, error) {
	var sc api.SignedChange
	b, err := base64.StdEncoding.DecodeString(header)
	if err == nil {
		err = json.Unmarshal(b, &sc)
	}
	if err != nil {
		return sc, errors.New("unreadable")
	}
	c := sc.Change
	want, _ := json.Marshal(ops)
	got, _ := json.Marshal(c.Ops)
	switch at := time.Unix(c.Time, 0); {
	case c.Network != s.networkName():
		return sc, fmt.Errorf("for another network (%q)", c.Network)
	case c.Device != self.PublicKey.String():
		return sc, errors.New("for another device")
	case self.User == "" || c.Person != self.User:
		return sc, errors.New("by someone who is not signed in on this device")
	case string(got) != string(want):
		return sc, errors.New("of other changes than this request makes")
	case at.Before(now.Add(-changeLife)) || at.After(now.Add(time.Minute)):
		return sc, errors.New("too old, or from the future: prepare it again")
	case c.Nonce == "":
		return sc, errors.New("without a nonce")
	}
	person, err := s.personLeaf(r.Context(), self.User)
	if err != nil {
		return sc, err
	}
	return sc, cosign.ChangeSignedBy(sc, person)
}

// handleChangeSign asks for a page on the device's own sign-in that signs a prepared change with
// the person's passkey (0.70): the change must be this device's and its person's, on this network.
func (s *Server) handleChangeSign(w http.ResponseWriter, r *http.Request, self store.Peer) {
	var req api.ChangeSignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || len(req.Change.Ops) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	c := req.Change
	if c.Network != s.networkName() || c.Device != self.PublicKey.String() || self.User == "" || c.Person != self.User {
		writeErr(w, http.StatusForbidden, "a change is signed on its own device, by the person signed in on it")
		return
	}
	if s.id == nil {
		writeErr(w, http.StatusNotImplemented, "this network's sign-in is not the control nodes' own: changes are signed with an SSH key")
		return
	}
	var lines []string
	for _, op := range c.Ops {
		lines = append(lines, api.DescribeOp(op))
	}
	start, err := s.id.StartChangeSign(r.Context(), c, lines)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, start)
}

// handleChangeSigned says whether a change is signed yet (waiting up to ?wait= seconds, at most 25).
func (s *Server) handleChangeSigned(w http.ResponseWriter, r *http.Request, self store.Peer) {
	if s.id == nil {
		writeErr(w, http.StatusNotImplemented, "this network's sign-in is not the control nodes' own")
		return
	}
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	deadline := time.Now().Add(time.Duration(min(max(wait, 0), 25)) * time.Second)
	for {
		st, err := s.id.ChangeSigned(r.Context(), r.PathValue("id"), self.User)
		if err != nil || st.Done || time.Now().After(deadline) {
			if err != nil {
				s.respondStoreErr(w, err)
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Second):
		}
	}
}
