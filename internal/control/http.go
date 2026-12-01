package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/credential"
	"entowire.com/ento/internal/names"
	"entowire.com/ento/internal/psk"
	"entowire.com/ento/internal/reqsig"
	"entowire.com/ento/internal/signed"
	"entowire.com/ento/internal/store"
	"entowire.com/ento/internal/token"
)

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathRedeem, s.handleRedeem)
	mux.HandleFunc("GET "+api.PathNetMap, s.peerOnly(s.handleNetMap))
	mux.HandleFunc("POST "+api.PathTokens, s.operatorOnly(s.handleCreateToken))
	mux.HandleFunc("GET "+api.PathTokens, s.operatorOnly(s.handleListTokens))
	mux.HandleFunc("DELETE "+api.PathTokens+"/{id}", s.operatorOnly(s.handleDeleteToken))
	mux.HandleFunc("GET "+api.PathRecord, s.operatorOnly(s.handleRecord))
	mux.HandleFunc("POST "+api.PathCheckIn, s.keyHolder(false, s.handleCheckIn))
	mux.HandleFunc("POST "+api.PathLogout, s.keyHolder(false, s.handleLogout))
	mux.HandleFunc("POST "+api.PathLeave, s.keyHolder(false, s.handleLeave))
	mux.HandleFunc("POST "+api.PathCredentialEnd, s.keyHolder(false, s.handleEndCredential))
	mux.HandleFunc("POST "+api.PathHWKey, s.keyHolder(false, s.handleHWKey))
	mux.HandleFunc("POST "+api.PathRotate, s.keyHolder(false, s.handleRotate))
	mux.HandleFunc("POST "+api.PathPSK, s.keyHolder(false, s.handlePSK))
	mux.HandleFunc("POST "+api.PathPSKConfirm, s.keyHolder(false, s.handlePSKConfirm))
	mux.HandleFunc("GET "+api.PathRoutes, s.operatorOnly(s.handleListRoutes))
	mux.HandleFunc("POST "+api.PathRoutes, s.adminOnly(s.handleAddRoute))
	mux.HandleFunc("DELETE "+api.PathRoutes+"/{name}", s.adminOnly(s.handleDeleteRoute))
	mux.HandleFunc("GET "+api.PathDNS, s.operatorOnly(s.handleListDNS))
	mux.HandleFunc("POST "+api.PathDNSRecords, s.adminOnly(s.handleAddDNSRecord))
	mux.HandleFunc("DELETE "+api.PathDNSRecords+"/{name}", s.adminOnly(s.handleDeleteDNSRecord))
	mux.HandleFunc("POST "+api.PathDNSForwards, s.adminOnly(s.handleAddDNSForward))
	mux.HandleFunc("DELETE "+api.PathDNSForwards+"/{zone}", s.adminOnly(s.handleDeleteDNSForward))
	mux.HandleFunc("PUT "+api.PathDNSDomain, s.adminOnly(s.handleSetDNSDomain))
	mux.HandleFunc("GET "+api.PathPersonKeys, s.adminOnly(s.handleListPersonKeys))
	mux.HandleFunc("POST "+api.PathPersonKeys, s.adminOnly(s.handleAddPersonKey))
	mux.HandleFunc("DELETE "+api.PathPersonKeys, s.adminOnly(s.handleDeletePersonKey))
	mux.HandleFunc("POST "+api.PathChangeSign, s.operatorOnly(s.handleChangeSign))
	mux.HandleFunc("GET "+api.PathChangeSign+"/{id}", s.operatorOnly(s.handleChangeSigned))
	mux.HandleFunc("POST "+api.PathApprovals, s.keyHolder(false, s.handleRequestApproval))
	mux.HandleFunc("GET "+api.PathApprovals, s.keyHolder(false, s.handlePendingApprovals))
	mux.HandleFunc("GET "+api.PathApprovals+"/{id}", s.keyHolder(false, s.handleApprovalStatus))
	mux.HandleFunc("POST "+api.PathApprovals+"/{id}", s.keyHolder(false, s.handleAnswerApproval))
	mux.HandleFunc("GET "+api.PathInfo, s.operatorOnly(s.handleInfo))
	mux.HandleFunc("GET "+api.PathPeers, s.operatorOnly(s.handleListPeers))
	mux.HandleFunc("PATCH "+api.PathPeers+"/{id}", s.operatorOnly(s.handleUpdatePeer))
	mux.HandleFunc("DELETE "+api.PathPeers+"/{id}", s.adminOnly(s.handleDeletePeer))
	mux.HandleFunc("POST "+api.PathUserSuspension, s.operatorOnly(s.handleSuspendUser))
	mux.HandleFunc("GET "+api.PathAudit, s.operatorOnly(s.handleAudit))
	mux.HandleFunc("GET "+api.PathPolicies, s.operatorOnly(s.handleListPolicies))
	mux.HandleFunc("POST "+api.PathPolicies, s.operatorOnly(s.handleAddPolicy))
	mux.HandleFunc("DELETE "+api.PathPolicies+"/{id}", s.operatorOnly(s.handleDeletePolicy))
	mux.HandleFunc("PATCH "+api.PathPolicies+"/{id}", s.adminOnly(s.handleUpdatePolicy))
	mux.HandleFunc("PUT "+api.PathPolicies+"/{id}/rules", s.operatorOnly(s.handleSetPolicyRules))
	mux.HandleFunc("POST "+api.PathPosture, s.keyHolder(false, s.handlePostureReport))
	mux.HandleFunc("GET "+api.PathUpdate+"/{version}/{name}", s.peerOnly(s.handleUpdateFile))
	mux.HandleFunc("GET "+api.PathAdminUpdates, s.operatorOnly(s.handleGetUpdates))
	mux.HandleFunc("PUT "+api.PathAdminUpdates, s.adminOnly(s.handleSetUpdates))
	mux.HandleFunc("GET "+api.PathPostureChecks, s.operatorOnly(s.handleListPostureChecks))
	mux.HandleFunc("POST "+api.PathPostureChecks, s.adminOnly(s.handleAddPostureCheck))
	mux.HandleFunc("DELETE "+api.PathPostureChecks+"/{name}", s.adminOnly(s.handleDeletePostureCheck))
	mux.HandleFunc("POST "+api.PathLogin, s.keyHolder(false, s.handleLoginStart))
	mux.HandleFunc("GET "+api.PathLogin, s.keyHolder(false, s.handleLoginStatus))
	mux.HandleFunc("POST "+api.PathLoginCode, s.keyHolder(false, s.handleLoginCode))
	mux.HandleFunc("GET "+api.PathAdminUI, s.keyHolder(false, s.operatorRole(s.handleAdminUI)))
	mux.HandleFunc("POST "+api.PathAdminUI, s.keyHolder(false, s.operatorRole(s.handleApproveAdminUI)))
	mux.HandleFunc("POST "+api.PathAuthorities, s.adminOnly(s.handleCreateAuthority))
	mux.HandleFunc("GET "+api.PathAuthorities, s.operatorOnly(s.handleListAuthorities))
	mux.HandleFunc("DELETE "+api.PathAuthorities+"/{name}", s.adminOnly(s.handleDeleteAuthority))
	mux.HandleFunc("PATCH "+api.PathAuthorities+"/{name}", s.adminOnly(s.handleUpdateAuthority))
	mux.HandleFunc("POST "+api.PathAuthorities+"/{name}/token", s.adminOnly(s.handleRotateAuthorityToken))
	mux.HandleFunc("PUT "+api.PathAuthorities+"/{name}/limit", s.adminOnly(s.handleAuthorityLimit))
	mux.HandleFunc("POST "+api.PathCredential, s.peerOnly(s.handleRenewCredential))
	mux.HandleFunc("POST "+api.PathAdminLinks, s.adminOnly(s.handleCreateLink))
	mux.HandleFunc("POST "+api.PathPlain, s.adminOnly(s.handleAddPlain))
	mux.HandleFunc("POST "+api.PathPlainSeen, s.keyHolder(false, s.handlePlainSeen))
	mux.HandleFunc("GET "+api.PathAdminLinks, s.operatorOnly(s.handleListLinks))
	mux.HandleFunc("PUT "+api.PathAdminLinks+"/{name}/token", s.adminOnly(s.handleSetLinkToken))
	mux.HandleFunc("DELETE "+api.PathAdminLinks+"/{name}", s.adminOnly(s.handleDeleteLink))
	mux.HandleFunc("PATCH "+api.PathAdminLinks+"/{name}", s.adminOnly(s.handleUpdateLink))
	mux.HandleFunc("GET "+api.PathPeople, s.adminOnly(s.handleListPeople))
	mux.HandleFunc("POST "+api.PathPeople, s.adminOnly(s.handleAddPerson))
	mux.HandleFunc("GET "+api.PathPeople+"/{id}", s.adminOnly(s.handleGetPerson))
	mux.HandleFunc("PATCH "+api.PathPeople+"/{id}", s.adminOnly(s.handleUpdatePerson))
	mux.HandleFunc("DELETE "+api.PathPeople+"/{id}", s.adminOnly(s.handleDeletePerson))
	mux.HandleFunc("DELETE "+api.PathPeople+"/{id}/passkeys/{name}", s.adminOnly(s.handleDeletePasskey))
	mux.HandleFunc("POST "+api.PathPeople+"/{id}/setup", s.adminOnly(s.handlePersonSetup))
	mux.HandleFunc("GET "+api.PathSignin, s.adminOnly(s.handleGetSignin))
	mux.HandleFunc("PUT "+api.PathSignin, s.adminOnly(s.handleSetSignin))
	mux.HandleFunc("GET "+api.PathProviders, s.adminOnly(s.handleListProviders))
	mux.HandleFunc("PUT "+api.PathProviders+"/{name}", s.adminOnly(s.handleSetProvider))
	mux.HandleFunc("DELETE "+api.PathProviders+"/{name}", s.adminOnly(s.handleDeleteProvider))
	mux.HandleFunc("DELETE "+api.PathPeople+"/{id}/providers/{name}", s.adminOnly(s.handleUnlinkProvider))
	mux.HandleFunc("POST "+api.PathGroups, s.adminOnly(s.handleAddGroup))
	mux.HandleFunc("DELETE "+api.PathGroups+"/{name}", s.adminOnly(s.handleDeleteGroup))
	mux.HandleFunc("POST "+api.PathLinks+"/{name}/credential", s.keyHolder(false, s.handleLinkCredential))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, api.Error{Error: msg})
}

// caller returns the overlay address of the request. The API only listens inside WireGuard, so
// this address is authenticated by the peer's key: it proves the device, not the program on it
// (see keyHolder).
func caller(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr(), true
}

type peerHandler func(w http.ResponseWriter, r *http.Request, self store.Peer)

func (s *Server) peerOnly(h peerHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		addr, ok := caller(r)
		if !ok {
			writeErr(w, http.StatusForbidden, "unknown caller")
			return
		}
		self, err := s.cfg.Store.PeerByAddress(r.Context(), addr)
		if errors.Is(err, store.ErrNotFound) {
			s.audit(r, nil, "api", r.Method+" "+r.URL.Path, "denied")
			writeErr(w, http.StatusForbidden, "not an enrolled peer")
			return
		}
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "temporarily unavailable")
			return
		}
		h(w, r, s.withRoles(self))
	}
}

// withRoles gives a device its role where nobody can sign in: a network without an identity
// Not yet). With one, a role takes a person signed in on the device too (store.Peer.derive, 0.54).
func (s *Server) withRoles(p store.Peer) store.Peer {
	if s.cfg.OIDC != nil || !p.Approved || p.Suspended || isolated(p) {
		return p
	}
	p.Admin, p.Operator = p.Machine.Admin, p.Machine.Operator && !p.Machine.Admin
	return p
}

// maxSignedBody bounds the body of a signed request (read before the handler, for the signature).
const maxSignedBody = 64 << 10

// uiSessionKey marks a request that came through a session of the admin interface (adminui.go):
// its value (a uiCaller) is the device the session belongs to, and the person who opened it by
// signing in, if they did. Only that handler sets it, never the plain API.
type uiSessionKey struct{}

type uiCaller struct {
	device int64
	person string // the identity provider's subject; "": opened with the device's key
}

// keyHolder admits a call only when it proves possession of the device's private key, not just its
// address: every process on a device shares the address, but only the agent, root or an
// administrator reads the key. The proof is a signature over the request (package reqsig), or, for
// administration only (sessions), a session of the admin interface, which such a signature opens,
// or the person signed in on the device by signing in on the page again. Sign-in and credentials for linked networks always need the signature.
func (s *Server) keyHolder(sessions bool, h peerHandler) http.HandlerFunc {
	return s.peerOnly(func(w http.ResponseWriter, r *http.Request, self store.Peer) {
		if c, ok := r.Context().Value(uiSessionKey{}).(uiCaller); ok {
			if sessions && c.device == self.ID {
				// A session the person opened by signing in lasts while they are signed in on the
				// device; its rights are theirs on it, as every role is (0.54).
				if c.person != "" && !personSignedIn(self, c.person) {
					writeErr(w, http.StatusUnauthorized, "no session: sign in again")
					return
				}
				h(w, r, self)
				return
			}
			writeErr(w, http.StatusForbidden, "this needs the device's key, not a session of the admin interface")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSignedBody))
		if err != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		now := time.Now()
		key, err := reqsig.ControlKey(s.cfg.PrivateKey, self.PublicKey)
		var nonce string
		if err == nil {
			nonce, err = reqsig.Verify(r, key, body, now)
		}
		if err == nil {
			err = s.nonces.Check(self.PublicKey.String(), nonce, now)
		}
		if err != nil {
			// A program on the device that is not the agent tried to act with its rights (or an
			// agent older than signed requests): worth an alert where the device is an admin's.
			// Recorded once a minute per device at most, so it cannot flood the record.
			// A replay carries the device's own valid signature: the same request sent twice, as an
			// HTTP client resends one on a dropped connection (a phone changing networks), not a
			// program without the key.
			action := "unsigned_call"
			if errors.Is(err, reqsig.ErrReplayed) {
				action = "signed_call_repeated"
			}
			if s.unsignedSeen(self.ID, now) {
				s.audit(r, &self, action, fmt.Sprintf("%s %s role=%s: %v", r.Method, r.URL.Path, roleName(self), err), "denied")
			}
			msg := "this call must be signed with the device's key (ento 0.11 or later, run as root or administrator)"
			if !errors.Is(err, reqsig.ErrUnsigned) {
				msg = err.Error()
			}
			writeErr(w, http.StatusUnauthorized, msg)
			return
		}
		h(w, r, self)
	})
}

// unsignedSeen reports whether a refused unsigned call of a device is worth an audit line: the
// first in a minute.
func (s *Server) unsignedSeen(id int64, now time.Time) bool {
	s.unsignedMu.Lock()
	defer s.unsignedMu.Unlock()
	if s.unsigned == nil || len(s.unsigned) > 10000 {
		s.unsigned = map[int64]time.Time{}
	}
	if now.Sub(s.unsigned[id]) < time.Minute {
		return false
	}
	s.unsigned[id] = now
	return true
}

func (s *Server) adminOnly(h peerHandler) http.HandlerFunc {
	return s.keyHolder(true, func(w http.ResponseWriter, r *http.Request, self store.Peer) {
		if !self.Admin || !self.Approved {
			s.audit(r, &self, "admin_api", r.Method+" "+r.URL.Path, "denied")
			writeErr(w, http.StatusForbidden, roleRefusal(self, "full administration: a person in admins signed in on a device in admin"))
			return
		}
		s.personAdministers(r.Context(), self)
		h(w, r, self)
	})
}

// operatorOnly admits admin and operator devices. Handlers of operator routes limit operators to
// what can be undone (mayOperate); everything else stays adminOnly: deleting devices, roles, links
// and authorities.
func (s *Server) operatorOnly(h peerHandler) http.HandlerFunc {
	return s.keyHolder(true, s.operatorRole(h))
}

// operatorRole admits approved admin and operator devices (the caller is already authenticated).
func (s *Server) operatorRole(h peerHandler) peerHandler {
	return func(w http.ResponseWriter, r *http.Request, self store.Peer) {
		readOnly := r.Method == http.MethodGet || r.URL.Path == api.PathAdminUI
		if !(self.Admin || self.Operator) && readOnly && s.isViewer(self) {
			h(w, r, self)
			return
		}
		if !(self.Admin || self.Operator) || !self.Approved {
			s.audit(r, &self, "admin_api", r.Method+" "+r.URL.Path, "denied")
			writeErr(w, http.StatusForbidden, roleRefusal(self, "administration: a person in admins or operators signed in on a device in admin or operator"))
			return
		}
		s.personAdministers(r.Context(), self)
		h(w, r, self)
	}
}

// roleRefusal says why a call that needs a role was refused, and what is missing: the person, or
func roleRefusal(self store.Peer, needs string) string {
	switch {
	case (self.Machine.Admin || self.Machine.Operator) && !(self.Person.Active && self.Person.Approved):
		return "this needs " + needs + "; nobody is signed in on this device: sign in first (ento agent login)"
	case self.Person.Active && (self.Person.Admin || self.Person.Operator) && !(self.Machine.Admin || self.Machine.Operator):
		return "this needs " + needs + "; this device is in neither admin nor operator, so its person only views here"
	}
	return "this needs " + needs
}

// roleName is a device's role, for audit lines.
func roleName(p store.Peer) string {
	switch {
	case p.Admin:
		return "admin"
	case p.Operator:
		return "operator"
	}
	return "none"
}

// mayOperate reports whether self may change target: admins any device, operators only devices
// with no role in either layer (their own included): not in admin or operator, and not bound to a
// person in admins or operators, whether or not that person is signed in now (a role takes both,
// 0.54, so the current role alone would leave an admin's device to operators while they are away).
func mayOperate(self, target store.Peer) bool {
	return self.Admin || !(target.Admin || target.Operator || target.Machine.Admin || target.Machine.Operator ||
		target.User != "" && (target.Person.Admin || target.Person.Operator))
}

func (s *Server) handleRedeem(w http.ResponseWriter, r *http.Request) {
	addr, ok := caller(r)
	if !ok || !s.cfg.Space.IsEnrollment(addr) {
		writeErr(w, http.StatusForbidden, "redeem is only possible from an enrollment address")
		return
	}
	var req api.RedeemRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	key, err := wgtypes.ParseKey(req.PublicKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid public key")
		return
	}
	// The permanent key's preshared key, agreed before anything is redeemed so that a malformed
	// exchange uses up no invitation.
	var pskCT string
	var agreed psk.Agreed
	if req.PSKEncapsulationKey != "" {
		if pskCT, agreed, err = psk.Answer(req.PSKEncapsulationKey, key); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var grant *store.Grant
	var claims credential.Claims
	var replaces *store.Peer // the device a named token (or a new membership) takes over from, for the record
	var tokenID int64        // the token being redeemed, for its invitation (invite.go)
	if tokens, err := s.cfg.Store.ActiveTokens(r.Context(), time.Now()); err == nil {
		for _, t := range tokens {
			if t.TempAddress != addr {
				continue
			}
			tokenID = t.ID
			if t.Name != "" && t.Replace {
				if old, err := s.peerNamed(r.Context(), t.Name); err == nil {
					replaces = &old
				}
			}
			if t.Authority != "" {
				// An authority's enrollment key is shared by its devices: each one proves with
				// a credential that the authority admits it, and the key stays configured.
				g, c, err := s.verifyGrant(r.Context(), t.Authority, req.Credential, key)
				if err != nil {
					s.audit(r, nil, "enrolled", "authority "+t.Authority+" "+credentialLabel(c)+": "+err.Error(), "denied")
					writeErr(w, http.StatusForbidden, "credential rejected: "+err.Error())
					return
				}
				grant, claims = &g, c
				if g.DeviceID != "" {
					if old, err := s.findPeer(r.Context(), func(p store.Peer) bool {
						return p.Authority == g.Authority && p.AuthorityDevice == g.DeviceID
					}); err == nil {
						replaces = &old
					}
				}
				continue
			}
			// Keep the temporary key reachable after redemption (see Server.grace).
			s.graceMu.Lock()
			s.grace[t.PublicKey] = gracePeer{
				peer:    wgPeer{AllowedIP: t.TempAddress, PresharedKey: t.PresharedKey},
				expires: time.Now().Add(redeemGrace),
			}
			s.graceMu.Unlock()
		}
	}
	peer, err := s.cfg.Store.Redeem(r.Context(), addr, key, req.Hostname, cleanOS(req.OS), time.Now(), grant)
	var taken *store.NameTakenError
	var full *store.AuthorityFullError
	switch {
	case errors.As(err, &full):
		s.audit(r, nil, "enrolled", fmt.Sprintf("authority %s key=%s %s: %v", grant.Authority, key, credentialLabel(claims), err), "denied")
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, store.ErrTokenUnusable):
		writeErr(w, http.StatusGone, err.Error())
		return
	case errors.Is(err, store.ErrMemberSuspended):
		s.audit(r, nil, "enrolled", fmt.Sprintf("authority %s key=%s %s: %v", grant.Authority, key, credentialLabel(claims), err), "denied")
		writeErr(w, http.StatusForbidden, err.Error())
		return
	case errors.Is(err, store.ErrKeyInUse):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.As(err, &taken):
		// The token's name was taken after it was issued (a rename); an administrator decides.
		s.audit(r, nil, "enrolled", "named token: "+err.Error(), "denied")
		writeErr(w, http.StatusConflict, "the name reserved for this device is taken: "+err.Error())
		return
	case err != nil:
		s.cfg.Logf("redeem: %v", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if tokenID != 0 && grant == nil {
		s.takeInvitation(r.Context(), tokenID, peer)
	}
	if placed, err := s.placeNewDevice(r.Context(), peer); err != nil {
		s.cfg.Logf("place new device %s: %v", peer.Hostname, err)
	} else {
		peer = placed
	}
	if pskCT != "" {
		// Current from the start: the device's first handshake with its permanent key uses it.
		if _, err := s.cfg.Store.UpdatePresharedKey(r.Context(), peer.ID, func(k store.PresharedKey, _ bool) (store.PresharedKey, error) {
			return store.PresharedKey{Current: agreed.Key, NextTag: agreed.Tag, ChangedAt: time.Now()}, nil
		}); err != nil {
			// The device joins without one, and agrees on one over its tunnel later.
			s.cfg.Logf("preshared key of new peer %d: %v", peer.ID, err)
			pskCT = ""
		}
	}
	// Add the permanent key before answering, so the agent can switch keys immediately. The other
	// control nodes pick it up on their next reconciliation.
	if err := s.reconcile(r.Context()); err != nil {
		s.cfg.Logf("reconcile after redeem: %v", err)
	}
	nodes, err := s.cfg.Store.ControlNodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.cfg.Logf("enrolled peer %d %s (reported %q, %s) at %s, approved=%v", peer.ID, peer.Hostname, peer.ReportedHostname,
		peer.PublicKey, peer.Address, peer.Approved)
	target := fmt.Sprintf("%s approved=%v groups=%s", peerLabel(peer), peer.Approved, strings.Join(peer.Groups, ","))
	if peer.Authority != "" {
		target += " authority=" + peer.Authority + " user=" + peer.UserName + " key=" + peer.PublicKey.String() + " " + credentialLabel(claims)
	}
	s.audit(r, &peer, "enrolled", target, "ok")
	if replaces != nil && replaces.ID != peer.ID {
		s.audit(r, &peer, "peer_replaced", peerLabel(*replaces), "ok")
	}
	writeJSON(w, http.StatusOK, api.RedeemResponse{
		Address: peer.Address.String(), Network: s.cfg.Space.Prefix.String(),
		Approved: peer.Approved, Controls: apiControls(nodes), PSKCiphertext: pskCT,
	})
}

func (s *Server) handleNetMap(w http.ResponseWriter, r *http.Request, self store.Peer) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	// A quiet device (a phone) learns of approvals waiting for its person from its map (0.34):
	// ?approvals=N is how many it knows of, and the map comes early when that changes.
	knownApprovals, aerr := strconv.Atoi(r.URL.Query().Get("approvals"))
	watchApprovals := aerr == nil && knownApprovals >= 0
	var version int64
	pending := 0
	if watchApprovals {
		version, pending = s.waitChangeOrApprovals(r.Context(), self, since, knownApprovals, longPollTimeout)
	} else {
		version = s.waitChange(r.Context(), since, longPollTimeout)
	}
	// Re-read the caller: the change we woke up for may concern it.
	self, err := s.cfg.Store.PeerByAddress(r.Context(), self.Address)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusForbidden, "not an enrolled peer")
		return
	}
	if err != nil { // e.g. shutting down, database unavailable: the agent fails over
		writeErr(w, http.StatusServiceUnavailable, "temporarily unavailable")
		return
	}
	nm, err := buildNetMap(r.Context(), s.cfg.Store, s.cfg.Space, self, version, s.cfg.NoGateways)
	nm.Hosts = s.cfg.Hosts
	nm.LinkForwards = s.cfg.LinkForwards
	nm.RecordDomain = s.cfg.RecordDomain
	nm.Update = s.offerUpdate(r.Context(), self)
	if watchApprovals {
		nm.Approvals, nm.Self.PendingApprovals = true, pending
	}
	if k, found, herr := s.hwKey(r.Context(), self.ID); herr == nil && found && k.Rotate {
		nm.Self.RotateKey = true
	}
	if err == nil {
		nm.DNS, err = s.dnsConfig(r.Context(), nm)
	}
	if err == nil {
		if serr := s.addSigned(r.Context(), &nm, self); serr != nil {
			s.cfg.Logf("netmap: signed rights: %v", serr) // in shadow: the map goes without them
		}
	}
	if err != nil {
		s.cfg.Logf("netmap: %v", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, nm)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, self store.Peer) {
	var req api.CreateTokenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	req.Groups = deviceGroups(req.Groups) // an invitation's groups are device groups
	if err := checkGroups(req.Groups, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkDeviceGroups(r.Context(), req.Groups); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.keepGroups(r.Context(), req.Groups)
	if req.Name != "" {
		if err := names.Check(req.Name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if !self.Admin {
			if used, err := s.namesInUse(r.Context()); err != nil {
				s.respondStoreErr(w, err)
				return
			} else if why := used[req.Name]; why != "" {
				s.audit(r, &self, "token_created", fmt.Sprintf("name %s: %s", req.Name, why), "denied")
				writeErr(w, http.StatusForbidden, "only admins name a new device after a route's gateway or a DNS record ("+why+")")
				return
			}
		}
	} else if req.Replace {
		writeErr(w, http.StatusBadRequest, "replacing a device needs its name")
		return
	}
	// A role group in an invitation gives the joining device that role (placeNewDevice): only
	// admins give roles, by the flag or by the groups (constitution 4.7).
	roles := s.roleSet(req.Groups)
	if !self.Admin && (req.Admin || req.Replace || len(roles) > 0) {
		s.audit(r, &self, "token_created", fmt.Sprintf("admin=%v replace=%v role groups=%s", req.Admin, req.Replace, strings.Join(roles, ",")), "denied")
		writeErr(w, http.StatusForbidden, "only admins create tokens that give a role (admin, operator or their groups) or replace a device")
		return
	}
	if req.Person != "" && !self.Admin {
		s.audit(r, &self, "token_created", "person "+req.Person, "denied")
		writeErr(w, http.StatusForbidden, "only admins invite a person with a device's words")
		return
	}
	if req.Words && time.Duration(req.TTLSeconds)*time.Second > maxWordsTTL {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("words are good for at most %s", maxWordsTTL))
		return
	}
	qrDomain := req.QRDomain
	if qrDomain != "" {
		var err error
		if qrDomain, err = token.JoinDomain(qrDomain); err != nil || !req.Words {
			writeErr(w, http.StatusBadRequest, "qr_domain: a domain, for words")
			return
		}
	} else if req.Words {
		qrDomain = s.cfg.RecordDomain
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = time.Hour // IssueToken's
	}
	if !s.changeGate(w, r, self, []api.ChangeOp{api.NewChangeOp(api.ChangeSet, signed.KindInvite,
		api.InvitationOp{Groups: req.Groups, Approve: req.Approve, Admin: req.Admin, TTL: int64(ttl / time.Second)})}) {
		return
	}
	tok, t, err := IssueToken(r.Context(), s.cfg.Store, TokenOptions{Groups: req.Groups, Approve: req.Approve,
		Admin: req.Admin, TTL: time.Duration(req.TTLSeconds) * time.Second, CreatedBy: peerLabel(self),
		Name: req.Name, Replace: req.Replace, Words: req.Words, Network: s.cfg.Space.Prefix})
	var taken *store.NameTakenError
	if errors.As(err, &taken) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.cfg.Logf("create token: %v", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if req.Person != "" {
		if err := InviteWithToken(r.Context(), s.cfg.Store, t, req.Person); err != nil {
			_ = s.cfg.Store.DeleteToken(r.Context(), t.ID)
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.checkVersion(r.Context()) // register the temporary peer right away
	action := "token_created"
	switch {
	case req.Admin || intersects(roles, s.adminGroups()):
		action = "admin_token_created"
	case len(roles) > 0:
		action = "operator_token_created"
	}
	target := fmt.Sprintf("approve=%v groups=%s ttl=%ds", req.Approve, strings.Join(req.Groups, ","), req.TTLSeconds)
	if req.Name != "" {
		target += fmt.Sprintf(" name=%s replace=%v", req.Name, req.Replace)
	}
	if req.Words {
		target += " words=true"
	}
	if req.Person != "" {
		target += " person=" + req.Person
	}
	s.audit(r, &self, action, target, "ok")
	res := api.CreateTokenResponse{Token: tok, ExpiresAt: t.ExpiresAt.UTC().Format(time.RFC3339)}
	if req.Words {
		res.Token, res.Words = "", tok
		if rec, err := NetworkRecord(r.Context(), s.cfg.Store, s.cfg.Space.Prefix); err == nil {
			res.Fingerprint = rec.Fingerprint()
		}
		// For phones to scan: the domain, the fingerprint and the words.
		if j, err := token.NewJoinCode(qrDomain, res.Fingerprint, tok); err == nil {
			res.JoinCode = j.String()
			if res.QRSVG, err = qrSVG(res.JoinCode); err != nil {
				s.cfg.Logf("enrollment QR code: %v", err)
			}
		}
	}
	writeJSON(w, http.StatusCreated, res)
}

// handleRecord returns the network record to publish for enrollment by words. It names nothing an
// enrolled device does not know already.
func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request, _ store.Peer) {
	rec, err := NetworkRecord(r.Context(), s.cfg.Store, s.cfg.Space.Prefix)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.NetworkRecordResponse{Record: rec.String(), Fingerprint: rec.Fingerprint()})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, _ store.Peer) {
	toks, err := s.cfg.Store.ActiveTokens(r.Context(), time.Now())
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	out := make([]api.TokenInfo, 0, len(toks))
	for _, t := range toks {
		out = append(out, api.TokenInfo{ID: t.ID, Groups: nonNilStrings(t.Groups), Approve: t.Approve, Admin: t.Admin,
			CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339), ExpiresAt: t.ExpiresAt.UTC().Format(time.RFC3339),
			CreatedBy: t.CreatedBy, Authority: t.Authority, Name: t.Name, Replace: t.Replace})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request, self store.Peer) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Store.DeleteToken(r.Context(), id); err != nil {
		s.respondStoreErr(w, err)
		return
	}
	s.audit(r, &self, "token_revoked", fmt.Sprintf("token %d", id), "ok")
	s.checkVersion(r.Context()) // withdraw its temporary peer right away
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request, self store.Peer) {
	nodes, err := s.cfg.Store.ControlNodes(r.Context())
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	out := api.AdminInfo{Network: s.cfg.Space.Prefix.String(), Node: s.cfg.Name, Version: s.cfg.Version,
		Self: peerInfo(self), SSO: s.cfg.OIDC != nil, People: s.people != nil, NoGateways: s.cfg.NoGateways, Viewer: !(self.Admin || self.Operator) && s.isViewer(self), PersonRoles: s.personRoles(), Services: s.serviceNames(), Account: s.accountPage(), Controls: []api.ControlInfo{}}
	for _, n := range nodes {
		out.Controls = append(out.Controls, api.ControlInfo{Name: n.Name, Address: n.Address.String(),
			Endpoint: n.Endpoint, LastSeen: n.LastSeen.UTC().Format(time.RFC3339)})
	}
	out.Cosigners = s.cosignerInfo()
	writeJSON(w, http.StatusOK, out)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func peerInfo(p store.Peer) api.PeerInfo {
	info := api.PeerInfo{ID: p.ID, PublicKey: p.PublicKey.String(), Address: p.Address.String(), Hostname: p.Hostname,
		ReportedHostname: p.ReportedHostname, OS: p.OS, Approved: p.Approved, Admin: p.Admin, Operator: p.Operator, Groups: p.Groups,
		Endpoint: p.Endpoint, User: p.UserName}
	if !p.LastSeen.IsZero() {
		info.LastSeen = p.LastSeen.UTC().Format(time.RFC3339)
	}
	info.Authority = p.Authority
	if !p.ApprovedUntil.IsZero() {
		info.ApprovedUntil = p.ApprovedUntil.UTC().Format(time.RFC3339)
	}
	info.Suspended = p.Suspended
	info.Groups = nonNilStrings(info.Groups)
	if !p.CreatedAt.IsZero() {
		info.CreatedAt = p.CreatedAt.UTC().Format(time.RFC3339)
	}
	if !p.LoginAt.IsZero() {
		info.LoginAt = p.LoginAt.UTC().Format(time.RFC3339)
	}
	info.MachineApproved, info.MachineGroups = p.Machine.Approved, p.Machine.Groups
	if p.User != "" && p.Authority == "" {
		info.PersonApproved, info.PersonGroups, info.PersonActive = p.Person.Approved, p.Person.Groups, p.Person.Active
		switch {
		case p.Person.Admin:
			info.PersonRole = "admin"
		case p.Person.Operator:
			info.PersonRole = "operator"
		}
		if p.Person.Active && !p.Person.Since.IsZero() {
			info.PersonSince = p.Person.Since.UTC().Format(time.RFC3339)
		}
		if !p.Person.ActivityAt.IsZero() {
			info.PersonActivityAt = p.Person.ActivityAt.UTC().Format(time.RFC3339)
		}
	}
	return info
}

func (s *Server) handleListPeers(w http.ResponseWriter, r *http.Request, _ store.Peer) {
	peers, err := s.cfg.Store.Peers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	policies, err := s.cfg.Store.Policies(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	ps, err := loadPosture(r.Context(), s.cfg.Store, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]api.PeerInfo, 0, len(peers))
	for _, p := range peers {
		out = append(out, peerInfo(p))
	}
	devicePosture(out, peers, policies, ps)
	if checkIns, err := s.cfg.Store.CheckIns(r.Context()); err == nil {
		checkInInfo(out, checkIns)
	}
	if keys, err := s.cfg.Store.HWKeys(r.Context()); err == nil {
		hwKeyInfo(out, keys)
	}
	if plain, err := s.cfg.Store.PlainPeers(r.Context()); err == nil && len(plain) > 0 {
		names := map[int64]string{}
		for _, p := range peers {
			names[p.ID] = p.Hostname
		}
		for i := range out {
			if pp, ok := plain[out[i].ID]; ok {
				out[i].Via = names[pp.Gateway]
				if out[i].Via == "" {
					out[i].Via = "(none: its gateway was deleted)"
				}
			}
		}
	}
	if psks, err := s.cfg.Store.PresharedKeys(r.Context()); err == nil {
		for i := range out {
			if k := psks[out[i].ID]; k.Current != (wgtypes.Key{}) {
				at := k.ChangedAt
				if at.IsZero() {
					at = time.Now()
				}
				out[i].PSKAt = at.UTC().Format(time.RFC3339)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

// peerByID and peerNamed find a device for administrative actions (small lists, rare calls).
func (s *Server) peerByID(ctx context.Context, id int64) (store.Peer, error) {
	return s.findPeer(ctx, func(p store.Peer) bool { return p.ID == id })
}

func (s *Server) peerNamed(ctx context.Context, name string) (store.Peer, error) {
	return s.findPeer(ctx, func(p store.Peer) bool { return p.Hostname == name })
}

func (s *Server) findPeer(ctx context.Context, match func(store.Peer) bool) (store.Peer, error) {
	peers, err := s.cfg.Store.Peers(ctx)
	if err != nil {
		return store.Peer{}, err
	}
	for _, p := range peers {
		if match(p) {
			return p, nil
		}
	}
	return store.Peer{}, store.ErrNotFound
}

// cleanOS keeps what an agent reports as its system to a short identifier (runtime.GOOS values).
func cleanOS(s string) string {
	s = names.Label(s)
	if len(s) > 16 {
		s = s[:16]
	}
	return s
}

func (s *Server) respondStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	var taken *store.NameTakenError
	if errors.As(err, &taken) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.cfg.Logf("store: %v", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) handleUpdatePeer(w http.ResponseWriter, r *http.Request, self store.Peer) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req api.UpdatePeerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	// Everything is checked before anything is written.
	current, err := s.peerByID(r.Context(), id)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if !self.Admin {
		if req.Admin != nil || req.Operator != nil {
			s.audit(r, &self, "peer_role", peerLabel(current), "denied")
			writeErr(w, http.StatusForbidden, "only admins change a device's role")
			return
		}
		if req.UnbindHardwareKey { // it weakens the device's identity: no operator undoes that
			s.audit(r, &self, "hwkey_unbound", peerLabel(current), "denied")
			writeErr(w, http.StatusForbidden, "only admins release a device's hardware key")
			return
		}
		if !mayOperate(self, current) {
			s.audit(r, &self, "peer_update", peerLabel(current), "denied")
			writeErr(w, http.StatusForbidden, "operators cannot change admin or operator devices")
			return
		}
	}
	if req.UseReportedHostname {
		if req.Hostname != nil {
			writeErr(w, http.StatusBadRequest, "give a new name or use the reported one, not both")
			return
		}
		if current.ReportedHostname == "" {
			writeErr(w, http.StatusBadRequest, "the device reported no host name")
			return
		}
		name := names.FromReported(current.ReportedHostname)
		req.Hostname = &name
	}
	if req.Hostname != nil {
		if err := names.Check(*req.Hostname); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// A route's gateway and a DNS record are found by name: renaming a device to or from such a
		// name moves a network's traffic or a name others use, which only admins do (A2,
		// constitution 4.7).
		if !self.Admin && *req.Hostname != current.Hostname {
			if used, err := s.namesInUse(r.Context()); err != nil {
				s.respondStoreErr(w, err)
				return
			} else if why := used[*req.Hostname] + used[current.Hostname]; why != "" {
				s.audit(r, &self, "peer_renamed", fmt.Sprintf("%s to %s: %s", peerLabel(current), *req.Hostname, why), "denied")
				writeErr(w, http.StatusForbidden, "only admins rename a device to or from a name a route or a DNS record uses ("+why+")")
				return
			}
		}
	}
	// Approving a device takes it out of isolated; withdrawing its approval puts it there.
	if req.Groups == nil && req.Approved != nil && current.Authority == "" {
		g := slices.DeleteFunc(slices.Clone(current.Machine.Groups), func(x string) bool { return x == IsolatedGroup })
		if !*req.Approved {
			g = append(g, IsolatedGroup)
		}
		req.Groups = &g
	}
	// A device's role is its groups (0.47): giving it one (ento admin role) puts it in that role's
	// group, out of isolated; taking one away takes it out of the role's groups.
	if self.Admin && req.Groups == nil && current.Authority == "" && (req.Admin != nil || req.Operator != nil) {
		g := slices.Clone(current.Machine.Groups)
		set := func(on bool, groups []string) {
			if on {
				g = slices.DeleteFunc(g, func(x string) bool { return x == IsolatedGroup })
				if !intersects(g, groups) {
					g = append(g, groups[0])
				}
			} else {
				g = slices.DeleteFunc(g, func(x string) bool { return slices.Contains(groups, x) })
			}
		}
		if req.Admin != nil {
			set(*req.Admin, s.adminGroups())
		}
		if req.Operator != nil {
			set(*req.Operator, s.operatorGroups())
		}
		req.Groups = &g
	}
	if req.Groups != nil && current.Authority == "" {
		g := deviceGroups(*req.Groups)
		req.Groups = &g
		if err := s.checkDeviceGroups(r.Context(), g); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.Groups != nil {
		if err := checkGroups(*req.Groups, false); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(s.roleSet(*req.Groups)) > 0 && s.isPlain(r.Context(), current.ID) {
			writeErr(w, http.StatusBadRequest, "a plain WireGuard peer is never in admin or operator (Constitution 6.1)")
			return
		}
		if current.Authority == "" {
			// A device's own groups decide its approval and roles: only admins move devices into or
			// out of the role groups, and nobody isolates or demotes the device they work from.
			old := current.Machine.Groups
			if !self.Admin && !slices.Equal(s.roleSet(*req.Groups), s.roleSet(old)) {
				s.audit(r, &self, "peer_role", peerLabel(current), "denied")
				writeErr(w, http.StatusForbidden, "only admins put devices in the admin or operator groups or take them out")
				return
			}
			approved, admin, operator := s.groupRights(*req.Groups)
			if req.Approved != nil && *req.Approved && !slices.Contains(*req.Groups, IsolatedGroup) {
				approved = true // approved explicitly, groups or not
			}
			if id == self.ID && (!approved || current.Machine.Admin && !admin) {
				writeErr(w, http.StatusBadRequest, "you cannot isolate this device or take away its admin group from it")
				return
			}
			if req.Approved == nil {
				req.Approved = &approved
			}
			if self.Admin {
				if req.Admin == nil {
					req.Admin = &admin
				}
				if req.Operator == nil {
					req.Operator = &operator
				}
			}
		}
		s.keepGroups(r.Context(), *req.Groups)
	}
	if id == self.ID && req.Admin != nil && !*req.Admin {
		writeErr(w, http.StatusBadRequest, "an admin cannot remove its own admin flag")
		return
	}
	if id == self.ID && ((req.Suspended != nil && *req.Suspended) || (req.Approved != nil && !*req.Approved)) {
		writeErr(w, http.StatusBadRequest, "an admin cannot suspend or unapprove itself")
		return
	}
	resumed := req.Suspended != nil && !*req.Suspended
	if req.Approved != nil && *req.Approved && (current.Suspended && !resumed || req.Suspended != nil && *req.Suspended) {
		writeErr(w, http.StatusConflict, "the device is suspended: resume it first")
		return
	}
	if req.SignOut && id == self.ID {
		writeErr(w, http.StatusBadRequest, "sign this device out on it (ento agent logout)")
		return
	}
	u := store.PeerUpdate{Hostname: req.Hostname, Approved: req.Approved, Admin: req.Admin, Operator: req.Operator,
		Groups: req.Groups, Suspended: req.Suspended}
	if req.SignOut {
		off := false
		u.PersonActive = &off
	}
	if after := current.With(u); !sameDeviceLeaf(current, after) && !s.changeGate(w, r, self, []api.ChangeOp{s.deviceOp(r.Context(), after)}) {
		return
	}
	p, err := s.cfg.Store.UpdatePeer(r.Context(), id, u)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if req.SignOut && current.Person.Active {
		s.audit(r, &self, "session_ended", fmt.Sprintf("%s reason=signed out by an administrator", userLabel(current)), "ok")
	}
	if req.UnbindHardwareKey {
		switch err := s.cfg.Store.DeleteHWKey(r.Context(), p.ID); {
		case err == nil:
			s.audit(r, &self, "hwkey_unbound", peerLabel(p)+" (its next hardware key binds)", "ok")
		case !errors.Is(err, store.ErrNotFound):
			s.respondStoreErr(w, err)
			return
		}
	}
	if p.Hostname != current.Hostname {
		s.audit(r, &self, "peer_renamed", fmt.Sprintf("%s (was %s)", peerLabel(p), current.Hostname), "ok")
		// A route's gateway is found by name: a rename to or from one changes where its traffic goes.
		if used, err := s.namesInUse(r.Context()); err == nil {
			for _, n := range []string{current.Hostname, p.Hostname} {
				if why := used[n]; strings.HasPrefix(why, "the gateway of route ") {
					s.audit(r, &self, "route_gateway_changed", fmt.Sprintf("%s: %s renamed to %s", why, current.Hostname, p.Hostname), "ok")
				}
			}
		}
	}
	if req.Suspended != nil {
		action := "peer_suspended"
		if !*req.Suspended {
			action = "peer_resumed"
			s.restartCheckIns(r.Context(), p.ID)
		}
		s.audit(r, &self, action, peerLabel(p), "ok")
	}
	if req.Approved != nil {
		action := "peer_approved"
		if !*req.Approved {
			action = "peer_unapproved"
		}
		s.audit(r, &self, action, peerLabel(p), "ok")
	}
	if req.Groups != nil {
		s.audit(r, &self, "peer_groups", peerLabel(p)+" groups="+strings.Join(p.Machine.Groups, ","), "ok")
	}
	if req.Admin != nil || req.Operator != nil {
		s.audit(r, &self, "peer_role", fmt.Sprintf("%s admin=%v operator=%v", peerLabel(p), p.Admin, p.Operator), "ok")
	}
	s.endUISessionsIfLess(r.Context(), current, p)
	if p.Suspended { // the binding ends with it; the machine's approval alone does not touch it
		_ = s.cfg.Store.DeleteSSOToken(r.Context(), p.ID, "")
	}
	writeJSON(w, http.StatusOK, peerInfo(p))
}

// handleSuspendUser suspends (or resumes) every device a user signed in on, e.g. when they leave:
// all of them lose their access at once, and no sign-in restores it until resumed. Operators reach
// only the devices they may change; the caller's own device is never suspended. Only this network's
// own sign-ins count: a namesake admitted through a linked network is someone else (their authority,
// or the device itself, is suspended instead).
func (s *Server) handleSuspendUser(w http.ResponseWriter, r *http.Request, self store.Peer) {
	var req api.SuspendUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.User) == "" {
		writeErr(w, http.StatusBadRequest, "invalid request: name the user")
		return
	}
	if req.Suspended && self.UserName != "" && (strings.EqualFold(req.User, self.UserName) || req.User == self.User) {
		writeErr(w, http.StatusConflict, "not your own devices: another admin does that")
		return
	}
	peers, err := s.cfg.Store.Peers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	action := "user_suspended"
	if !req.Suspended {
		action = "user_resumed"
	}
	res := api.SuspendUserResult{User: req.User, Changed: []api.PeerInfo{}, Skipped: []api.SkippedDevice{}}
	// The devices it changes, signed as one change of rights (changes.go).
	var ops []api.ChangeOp
	for _, p := range peers {
		mine := p.Authority == "" && (p.User == req.User || (p.UserName != "" && strings.EqualFold(p.UserName, req.User)))
		if mine && p.ID != self.ID && mayOperate(self, p) && p.Suspended != req.Suspended {
			suspended := req.Suspended
			ops = append(ops, s.deviceOp(r.Context(), p.With(store.PeerUpdate{Suspended: &suspended})))
		}
	}
	if !s.changeGate(w, r, self, ops) {
		return
	}
	var names []string
	for _, p := range peers {
		if p.Authority != "" || !(p.User == req.User || (p.UserName != "" && strings.EqualFold(p.UserName, req.User))) {
			continue
		}
		skip := func(reason string) {
			res.Skipped = append(res.Skipped, api.SkippedDevice{ID: p.ID, Hostname: p.Hostname, Reason: reason})
		}
		switch {
		case p.ID == self.ID:
			skip("the calling device")
			continue
		case !mayOperate(self, p):
			skip("an admin or operator device: only admins change it")
			continue
		case p.Suspended == req.Suspended:
			skip("already " + map[bool]string{true: "suspended", false: "not suspended"}[req.Suspended])
			continue
		}
		suspended := req.Suspended
		updated, err := s.cfg.Store.UpdatePeer(r.Context(), p.ID, store.PeerUpdate{Suspended: &suspended})
		if err != nil {
			skip("not changed: " + err.Error())
			continue
		}
		if req.Suspended {
			_ = s.cfg.Store.DeleteSSOToken(r.Context(), p.ID, "")
			s.endUISessionsIfLess(r.Context(), p, updated)
		}
		if !suspended {
			s.restartCheckIns(r.Context(), p.ID)
		}
		res.Changed = append(res.Changed, peerInfo(updated))
		names = append(names, updated.Hostname)
	}
	if len(res.Changed) == 0 && len(res.Skipped) == 0 {
		writeErr(w, http.StatusNotFound, "no device of that user")
		return
	}
	result := "ok"
	if len(res.Changed) == 0 {
		result = "denied"
	}
	s.audit(r, &self, action, fmt.Sprintf("user=%s devices=%s skipped=%d", req.User, strings.Join(names, ","), len(res.Skipped)), result)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeletePeer(w http.ResponseWriter, r *http.Request, self store.Peer) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if id == self.ID {
		writeErr(w, http.StatusBadRequest, "an admin cannot delete itself")
		return
	}
	if gone, err := s.peerByID(r.Context(), id); err == nil {
		op := api.NewChangeOp(api.ChangeRemove, signed.KindDevice, api.DeviceLeaf{Key: gone.PublicKey.String()})
		if !s.changeGate(w, r, self, []api.ChangeOp{op}) {
			return
		}
	}
	if err := s.cfg.Store.DeletePeer(r.Context(), id); err != nil {
		s.respondStoreErr(w, err)
		return
	}
	s.audit(r, &self, "peer_deleted", fmt.Sprintf("peer %d", id), "ok")
	s.checkVersion(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request, _ store.Peer) {
	pols, err := s.cfg.Store.Policies(r.Context())
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	out := make([]api.Policy, 0, len(pols))
	for _, p := range pols {
		out = append(out, apiPolicy(p))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleAddPolicy adds a policy. Requiring posture checks is for admins: operators add policies
// without checks only.
func (s *Server) handleAddPolicy(w http.ResponseWriter, r *http.Request, self store.Peer) {
	var req api.Policy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Source == "" || req.Destination == "" {
		writeErr(w, http.StatusBadRequest, "source and destination are required")
		return
	}
	// The source: who on which devices (rules.go); the destination: a group, every device, a route
	// or a forwarded service.
	src, err := s.ruleSource(r.Context(), req.Source, req.On)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Source = src
	if strings.HasPrefix(req.Destination, "*") && req.Destination != "*" || strings.Contains(req.Destination, onSep) {
		writeErr(w, http.StatusBadRequest, "a destination is devices (a device group or *), a route or a forwarded service: never who is signed in")
		return
	}
	if !isService(req.Destination) {
		resolved, err := s.resolveRuleGroup(r.Context(), req.Destination)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Destination = resolved
		if err := checkGroups([]string{req.Destination}, true); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.checkService(req.Destination, req.Ports); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.keepGroups(r.Context(), ruleGroups(store.Policy{Source: req.Source, Destination: req.Destination}))
	if err := s.checkPolicyRoute(r.Context(), store.Policy{Source: req.Source, Destination: req.Destination}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	checks, err := postureNames(req.Posture)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rules, err := policyPorts(req.Ports)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// (false from an older ento admin) is not asked: the policy is one way whatever it says.
	candidate := store.Policy{Source: req.Source, Destination: req.Destination, Posture: checks, OneWay: true, Ports: rules}
	if len(checks) > 0 && !self.Admin {
		s.audit(r, &self, "policy_added", policyLabel(candidate), "denied")
		writeErr(w, http.StatusForbidden, "only admins attach posture checks to policies")
		return
	}
	all, err := s.cfg.Store.Policies(r.Context())
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if !self.Admin {
		// Operators cannot make an admin's checks moot with a policy of their own.
		for _, o := range all {
			if bypasses(candidate, o) {
				s.audit(r, &self, "policy_added", fmt.Sprintf("%s (would bypass policy %d)", policyLabel(candidate), o.ID), "denied")
				writeErr(w, http.StatusForbidden, fmt.Sprintf("policy %d requires posture checks (%s) of devices this policy would connect without them: only admins add it",
					o.ID, strings.Join(o.Posture, ",")))
				return
			}
		}
	}
	if !s.changeGate(w, r, self, []api.ChangeOp{ruleOp(api.ChangeSet, candidate)}) {
		return
	}
	p, err := s.cfg.Store.AddPolicy(r.Context(), candidate)
	if noSuchCheck(w, err) {
		return
	}
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if !slices.Equal(p.Posture, checks) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("policy %d between these groups exists, requiring other posture checks (%s): change its checks instead",
			p.ID, strings.Join(p.Posture, ",")))
		return
	}
	if !p.OneWay {
		writeErr(w, http.StatusConflict, fmt.Sprintf("%s exists, an old rule both ways with posture checks: delete it, then add the policy and its reverse",
			policyLabel(p)))
		return
	}
	if !slices.Equal(p.Ports, candidate.Ports) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("%s exists with other ports: change its ports instead", policyLabel(p)))
		return
	}
	s.audit(r, &self, "policy_added", policyLabel(p), "ok")
	if len(checks) > 0 {
		s.postureChanged(r.Context())
	}
	out := apiPolicy(p)
	out.Warnings = append(policyWarnings(p, all), s.enforcementWarnings(r.Context(), p)...)
	writeJSON(w, http.StatusCreated, out)
}

// handleSetPolicyRules changes a policy's ports (and makes an old one both ways one way: rules go
// one way, a request's one_way is not asked). Operators may, as they may remove the policy and add
// it again, except for a policy that requires posture checks (as for removing it).
func (s *Server) handleSetPolicyRules(w http.ResponseWriter, r *http.Request, self store.Peer) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req api.PolicyRulesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	rules, err := policyPorts(req.Ports)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	before, err := s.policyByID(r.Context(), id)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if len(before.Posture) > 0 && !self.Admin {
		s.audit(r, &self, "policy_rules", policyLabel(before), "denied")
		writeErr(w, http.StatusForbidden, "only admins change a policy that requires posture checks")
		return
	}
	after := before
	after.OneWay, after.Ports = true, rules
	if !s.changeGate(w, r, self, []api.ChangeOp{ruleOp(api.ChangeRemove, before), ruleOp(api.ChangeSet, after)}) {
		return
	}
	p, err := s.cfg.Store.SetPolicyRules(r.Context(), id, true, rules)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	s.audit(r, &self, "policy_rules", fmt.Sprintf("%s (was %s)", policyLabel(p), policyLabel(before)), "ok")
	s.checkVersion(r.Context())
	out := apiPolicy(p)
	out.Warnings = s.enforcementWarnings(r.Context(), p)
	writeJSON(w, http.StatusOK, out)
}

// handleDeletePolicy removes a policy. One that requires posture checks only admins remove:
// operators could otherwise replace it with one without them.
func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request, self store.Peer) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.policyByID(r.Context(), id)
	if err != nil {
		s.respondStoreErr(w, err)
		return
	}
	if len(p.Posture) > 0 && !self.Admin {
		s.audit(r, &self, "policy_deleted", policyLabel(p), "denied")
		writeErr(w, http.StatusForbidden, "only admins remove a policy that requires posture checks")
		return
	}
	if !s.changeGate(w, r, self, []api.ChangeOp{ruleOp(api.ChangeRemove, p)}) {
		return
	}
	if err := s.cfg.Store.DeletePolicy(r.Context(), id); err != nil {
		s.respondStoreErr(w, err)
		return
	}
	s.audit(r, &self, "policy_deleted", policyLabel(p), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// loginInterval is the least time between two sign-ins started by one device. A variable for tests.
var loginInterval = 5 * time.Second

func (s *Server) loginAllowed(id int64, now time.Time) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginStarts == nil {
		s.loginStarts = map[int64]time.Time{}
	}
	if last, ok := s.loginStarts[id]; ok && now.Sub(last) < loginInterval {
		return false
	}
	for k, t := range s.loginStarts { // forget old starts, so the map stays small
		if now.Sub(t) > time.Hour {
			delete(s.loginStarts, k)
		}
	}
	s.loginStarts[id] = now
	return true
}

func (s *Server) handleLoginStart(w http.ResponseWriter, r *http.Request, self store.Peer) {
	if s.oidc == nil {
		writeErr(w, http.StatusNotImplemented, "SSO is not configured on this deployment")
		return
	}
	if self.Suspended { // unreachable while suspended devices are no WireGuard peers; kept as a guard
		writeErr(w, http.StatusForbidden, "the device is suspended")
		return
	}
	// Signing in opens the device's person layer with its person's rights, on top of what its
	// machine layer has (0.27: a laptop approved by its token, in group laptops, stays connected
	// without anyone signed in). A device admitted through a linked network has its rights from that
	// network's authority alone.
	if self.Authority != "" {
		writeErr(w, http.StatusForbidden, "devices admitted through a linked network do not sign in here")
		return
	}
	// Each start asks the identity provider for a device code: one every few seconds per device.
	if !s.loginAllowed(self.ID, time.Now()) {
		writeErr(w, http.StatusTooManyRequests, "a sign-in was started moments ago; wait a few seconds")
		return
	}
	// An app on the device may ask for a sign-in that ends in it (0.56): no code to type.
	var req api.LoginStartRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "invalid request")
			return
		}
	}
	var start api.LoginStart
	var err error
	if req.Here && s.hereOn() && s.hereGuarded(r.Context(), self) {
		// The device's own sign-in (here.go): opened in the device's browser, nothing to type.
		s.takeHereDone(r.Context(), self.ID) // an older one is not this one
		start = s.oidc.startHere(self.ID, s.id.HereURL(""))
	} else if s.oidc.appRedirect(req.Redirect) {
		hint := self.UserLogin
		if hint == "" && strings.Contains(self.UserName, "@") {
			hint = self.UserName
		}
		start, err = s.oidc.startApp(r.Context(), self.ID, req.Redirect, hint, s.signInParams(self))
	} else {
		start, err = s.oidc.start(r.Context(), self.ID, s.signInParams(self), s.loginDone(self))
	}
	if err != nil {
		s.cfg.Logf("sso login start: %v", err)
		writeErr(w, http.StatusBadGateway, "identity provider unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.inviteStart(r, self, start))
}

// loginDone applies a completed sign-in of device self: the person's rights from their groups, the
// refresh token kept, the audit.
func (s *Server) loginDone(self store.Peer) func(c idClaims, refreshToken string) error {
	return func(c idClaims, refreshToken string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.bindPerson(ctx, self, c, refreshToken, "")
	}
}

// bindPerson signs a person in on device self (any person on any device; the one before is signed
// out), but not on a device invited for another account. via says how, for the audit ("": a device
// code, or an app's sign-in).
func (s *Server) bindPerson(ctx context.Context, self store.Peer, c idClaims, refreshToken, via string) error {
	{
		// A device invited for an account (invite.go) is that account's: nobody else's sign-in binds it.
		if want := s.invitedPerson(ctx, self.ID); want != "" && c.Subject != want {
			s.audit(nil, &self, "login", fmt.Sprintf("%s: %s signed in on a device invited for account %s: refused", peerLabel(self), c.name(), want), "denied")
			return errors.New("this device was invited for another account: sign in with that one")
		}
		p, err := applyLogin(ctx, s.cfg.Store, s.oidc.cfg, self.ID, c)
		if err != nil {
			s.cfg.Logf("sso login for peer %d: %v", self.ID, err)
			return errors.New("the sign-in could not be applied")
		}
		s.keepSSOToken(ctx, p.ID, c.Subject, refreshToken)
		s.cfg.Logf("sso: peer %d %s is now %q (approved=%v admin=%v operator=%v groups=%q)", p.ID, p.Hostname, p.UserName,
			p.Approved, p.Admin, p.Operator, p.Groups)
		// Whose device it was: a sign-in that binds a device to a person for the first time, or to
		// another person, and makes it an admin or operator device is how a phished sign-in (someone
		// signing in with a code another device asked for) shows: binding=new or changed in the
		// audit, for whoever reads it (nothing raises it yet).
		binding := "same"
		switch {
		case self.User == "":
			binding = "new"
		case self.User != c.Subject:
			binding = "changed"
		}
		// binding=... ends the line, for tools that read it.
		if via != "" {
			via = " " + via
		}
		s.audit(nil, &p, "login", fmt.Sprintf("%s%s approved=%v admin=%v operator=%v groups=%s binding=%s", peerLabel(p), via, p.Approved, p.Admin,
			p.Operator, strings.Join(p.Groups, ","), binding), "ok")
		s.checkVersion(ctx)
		return nil
	}
}

// handleLoginCode finishes a sign-in this device started for its app (api.LoginCodeRequest): only
// with the state that sign-in sent, so a sign-in that someone else's link started, ending in this
// device's app, is refused.
func (s *Server) handleLoginCode(w http.ResponseWriter, r *http.Request, self store.Peer) {
	if s.oidc == nil {
		writeErr(w, http.StatusNotImplemented, "SSO is not configured on this deployment")
		return
	}
	var req api.LoginCodeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil || req.State == "" || (req.Code == "" && req.Error == "") {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	l, err := s.oidc.finishApp(r.Context(), self.ID, req, s.loginDone(self))
	if err != nil {
		s.audit(r, &self, "login", peerLabel(self)+": a sign-in code this device did not ask for", "denied")
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if l.state == "failed" {
		s.audit(r, &self, "login", peerLabel(self)+": "+l.errMsg, "failed")
	}
	cur, err := s.cfg.Store.PeerByPublicKey(r.Context(), self.PublicKey)
	if err != nil {
		cur = self
	}
	writeJSON(w, http.StatusOK, api.LoginStatus{State: l.state, User: l.user, Error: l.errMsg, Approved: cur.Approved})
}

func (s *Server) handleLoginStatus(w http.ResponseWriter, r *http.Request, self store.Peer) {
	if s.oidc == nil {
		writeErr(w, http.StatusNotImplemented, "SSO is not configured on this deployment")
		return
	}
	if l, ok := s.oidc.status(self.ID); ok && l.here && l.state == "pending" {
		// Signed in on the device's own page, on whichever control node served it.
		s.oidc.hereDone(self.ID, s.takeHereDone(r.Context(), self.ID))
		if p, err := s.cfg.Store.PeerByAddress(r.Context(), self.Address); err == nil {
			self = p // approved by that sign-in
		}
	}
	l, ok := s.oidc.status(self.ID)
	if !ok {
		writeJSON(w, http.StatusOK, api.LoginStatus{State: "none", Approved: self.Approved, User: self.UserName})
		return
	}
	writeJSON(w, http.StatusOK, api.LoginStatus{State: l.state, User: l.user, Error: l.errMsg, Approved: self.Approved})
}
