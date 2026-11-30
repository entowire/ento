package cosign

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
	"entowire.com/ento/internal/signed"
)

// Freshness and devices' own questions (0.72; constitution 8.6). The control nodes deliver signed
// rights; every few minutes they bring each co-signer the rights a majority signed, and the
// co-signer signs that they are still the newest it signed (signed.Fresh), if they are. It keeps
// those rights and their leaves, so that a device whose freshness is too old can ask it for its
// own part of them (Part), over its tunnel with the co-signer (node.go).

// majorityFile keeps the newest rights a majority signed, with their leaves.
const majorityFile = "cosign-majority.json"

// PathFresh is where control nodes have a co-signer sign freshness (POST signed.Signed, the rights
// a majority signed, answered with a signed.Fresh).
const PathFresh = "/v1/cosign/fresh"

// FreshEvery is how often control nodes have the co-signers sign freshness.
const FreshEvery = 5 * time.Minute

// majority is the newest rights a majority of the co-signers signed, with their leaves.
type majority struct {
	Signed signed.Signed `json:"signed"`
	Leaves []signed.Leaf `json:"leaves"`
}

// ErrNotNewest: freshness asked for rights that are not the newest this co-signer signed.
var ErrNotNewest = errors.New("not the newest rights this co-signer signed")

// keepMajority keeps sg, which a majority signed, with leaves (s locked).
func (s *Server) keepMajority(sg signed.Signed, leaves []signed.Leaf) error {
	if s.majority != nil && s.majority.Signed.Statement == sg.Statement {
		return nil
	}
	m := &majority{Signed: sg, Leaves: leaves}
	b, _ := json.Marshal(m)
	if err := writeFile(filepath.Join(s.dir, majorityFile), b); err != nil {
		return err
	}
	s.majority = m
	if s.onMajority != nil {
		s.onMajority(leaves)
	}
	return nil
}

// Fresh signs that sg's rights, which a majority of the co-signers signed, are the newest this one
// signed, now.
func (s *Server) Fresh(sg signed.Signed) (signed.Fresh, error) {
	if len(s.peers) == 0 {
		return signed.Fresh{}, errors.New("a co-signer without its peers (--peers) cannot tell a majority")
	}
	if err := signed.Verify(sg, s.network, s.peers, nil); err != nil {
		return signed.Fresh{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil || sg.Statement != *s.last {
		return signed.Fresh{}, ErrNotNewest
	}
	if err := s.keepMajority(sg, s.leafList()); err != nil {
		return signed.Fresh{}, err
	}
	return signed.SignFresh(sg.Statement, time.Now(), s.key), nil
}

// leafList is the last rights' leaves (s locked).
func (s *Server) leafList() []signed.Leaf {
	out := make([]signed.Leaf, 0, len(s.leaves))
	for _, l := range s.leaves {
		out = append(out, l)
	}
	return out
}

// DeviceRights is the part of the newest rights a majority signed of the device at address addr,
// for the peers it names (rights.Part), with this co-signer's freshness when they are still the
// newest it signed.
func (s *Server) DeviceRights(addr string, req api.CosignRightsRequest) (api.SignedRights, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.majority
	if m == nil {
		return api.SignedRights{}, errors.New("no rights a majority signed yet")
	}
	part, ok := rights.Part(m.Leaves, addr, req.Peers)
	if !ok {
		return api.SignedRights{}, fmt.Errorf("no device at %s in rights %d", addr, m.Signed.Statement.Count)
	}
	tree := signed.NewTree(m.Leaves)
	out := api.SignedRights{Signed: m.Signed, Keys: slices.Clone(s.peers)}
	for _, l := range part {
		proof, ok := tree.Prove(l)
		if !ok {
			continue
		}
		out.Leaves, out.Proofs = append(out.Leaves, l), append(out.Proofs, proof)
	}
	if s.last != nil && *s.last == m.Signed.Statement {
		out.Fresh = []signed.Fresh{signed.SignFresh(m.Signed.Statement, time.Now(), s.key)}
	}
	return out, nil
}

// CollectFresh asks every co-signer (their URLs) to sign sg's freshness, at once, and returns the
// signatures it got within the context's time, with why each other one is missing.
func CollectFresh(ctx context.Context, client *http.Client, urls []string, sg signed.Signed) ([]signed.Fresh, []error) {
	body, _ := json.Marshal(sg)
	type result struct {
		f   signed.Fresh
		err error
	}
	out := make(chan result, len(urls))
	for _, u := range urls {
		go func() {
			var f signed.Fresh
			err := postJSON(ctx, client, u+PathFresh, body, &f)
			out <- result{f, err}
		}()
	}
	var fresh []signed.Fresh
	var errs []error
	for range urls {
		r := <-out
		if r.err != nil {
			errs = append(errs, r.err)
		} else {
			fresh = append(fresh, r.f)
		}
	}
	return fresh, errs
}

// postJSON posts body to u and reads the JSON answer into out.
func postJSON(ctx context.Context, client *http.Client, u string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d %s", u, res.StatusCode, bytes.TrimSpace(b))
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	return nil
}
