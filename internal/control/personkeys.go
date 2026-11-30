package control

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/sshsig"
	"entowire.com/ento/internal/store"
)

// People's SSH keys (0.69; constitution 2.1, 8.4): what a person signs changes of rights with,
// besides their passkeys. They are rights themselves: in the signed rights (a person's leaf), and
// added or removed by full administration only. A key in a file, not on a hardware key, is taken
// with a warning: anything that reads the file signs as that person.

const fileKeyWarning = "this key is not on a hardware key: anything that can read its file signs as this person"

// personSubject finds a person by what a device they signed in on knows of them: their subject,
// e-mail or user name. ok false: no device has had them.
func (s *Server) personSubject(ctx context.Context, who string) (subject, name string, ok bool, err error) {
	peers, err := s.cfg.Store.Peers(ctx)
	if err != nil {
		return "", "", false, err
	}
	for _, p := range peers {
		if p.User != "" && (p.User == who || strings.EqualFold(p.UserName, who) || strings.EqualFold(p.UserLogin, who)) {
			name = cmp.Or(p.UserName, p.UserLogin, p.User)
			return p.User, name, true, nil
		}
	}
	return "", "", false, nil
}

func apiPersonKey(k store.PersonKey) api.PersonKey {
	out := api.PersonKey{Person: k.Subject, Name: k.Name, Key: k.Key, Hardware: sshsig.HardwareKey(k.Key),
		CreatedAt: stamp(k.CreatedAt), CreatedBy: k.CreatedBy}
	if !out.Hardware {
		out.Warning = fileKeyWarning
	}
	return out
}

func (s *Server) handleListPersonKeys(w http.ResponseWriter, r *http.Request, _ store.Peer) {
	ks, err := s.cfg.Store.PersonKeys(r.Context())
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	out := make([]api.PersonKey, 0, len(ks))
	for _, k := range ks {
		out = append(out, apiPersonKey(k))
	}
	writeJSON(w, http.StatusOK, out)
}

// personKeyRequest reads a request and finds its person and key.
func (s *Server) personKeyRequest(w http.ResponseWriter, r *http.Request) (subject, name, key string, ok bool) {
	var req api.AddPersonKeyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return "", "", "", false
	}
	key, err := sshsig.Normalize(req.Key)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return "", "", "", false
	}
	subject, name, found, err := s.personSubject(r.Context(), strings.TrimSpace(req.Person))
	switch {
	case err != nil:
		s.respondStoreErr(w, err)
		return "", "", "", false
	case !found:
		writeErr(w, http.StatusNotFound, fmt.Sprintf("no device has had %q signed in on it: a person's key is added once they have signed in somewhere", req.Person))
		return "", "", "", false
	}
	return subject, name, key, true
}

func (s *Server) handleAddPersonKey(w http.ResponseWriter, r *http.Request, self store.Peer) {
	subject, name, key, ok := s.personKeyRequest(w, r)
	if !ok {
		return
	}
	k := store.PersonKey{Subject: subject, Name: name, Key: key, CreatedAt: time.Now(), CreatedBy: peerLabel(self)}
	x, err := s.personLeaf(r.Context(), subject)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if !slices.Contains(x.Keys, key) {
		x.Keys = append(slices.Clone(x.Keys), key)
		slices.Sort(x.Keys)
		if !s.changeGate(w, r, self, []api.ChangeOp{personLeafOp(x)}) {
			return
		}
	}
	if err := s.cfg.Store.AddPersonKey(r.Context(), k); err != nil {
		if errors.Is(err, store.ErrExists) {
			writeErr(w, http.StatusConflict, name+" has that key already")
			return
		}
		s.respondStoreErr(w, err)
		return
	}
	out := apiPersonKey(k)
	what := fmt.Sprintf("%s: SSH key %s", name, sshKeyLabel(key))
	if !out.Hardware {
		what += " (not on a hardware key)"
	}
	s.audit(r, &self, "person_key_added", what, "ok")
	s.checkVersion(r.Context())
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleDeletePersonKey(w http.ResponseWriter, r *http.Request, self store.Peer) {
	subject, name, key, ok := s.personKeyRequest(w, r)
	if !ok {
		return
	}
	x, err := s.personLeaf(r.Context(), subject)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if slices.Contains(x.Keys, key) {
		x.Keys = slices.DeleteFunc(slices.Clone(x.Keys), func(k string) bool { return k == key })
		if !s.changeGate(w, r, self, []api.ChangeOp{personLeafOp(x)}) {
			return
		}
	}
	if err := s.cfg.Store.DeletePersonKey(r.Context(), subject, key); err != nil {
		s.respondStoreErr(w, err)
		return
	}
	s.audit(r, &self, "person_key_removed", fmt.Sprintf("%s: SSH key %s", name, sshKeyLabel(key)), "ok")
	s.checkVersion(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// sshKeyLabel is a key as the audit names it: its type and the end of its key.
func sshKeyLabel(key string) string {
	typ, k, _ := strings.Cut(key, " ")
	if len(k) > 12 {
		k = "..." + k[len(k)-12:]
	}
	return typ + " " + k
}
