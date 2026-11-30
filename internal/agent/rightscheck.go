package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
)

// checkRights decides the map's peers' rights from what it says they were decided from, and says
// where that differs (rights.Check, 0.65), and checks the device's part of the signed rights
// against them (rights.CheckSigned, 0.67): in the log when it changes, and at each check-in. It
// changes nothing the device does.
func (a *runner) checkRights(nm api.NetMap) {
	d := rights.Check(nm)
	a.mu.Lock()
	last := a.lastSigned
	a.mu.Unlock()
	keysNote := a.cosignerKeys(&nm)
	sd, seen := rights.CheckSigned(nm, last)
	if keysNote != "" {
		sd = strings.TrimPrefix(sd+"; "+keysNote, "; ")
	}
	switch {
	case d == "":
		d = sd
	case sd != "":
		d += "; " + sd
	}
	a.mu.Lock()
	was := a.rightsCheck
	a.rightsCheck = d
	if seen != nil {
		a.lastSigned = seen
	}
	a.mu.Unlock()
	switch {
	case d != "" && d != was:
		a.cfg.Logf("rights decided here differ from the network map v%d: %s", nm.Version, d)
	case d == "" && was != "":
		a.cfg.Logf("rights decided here agree with the network map v%d again", nm.Version)
	}
	if seen != nil && (last == nil || seen.Count != last.Count) {
		a.cfg.Logf("signed rights %d: signed by a majority of the co-signers", seen.Count)
	}
}

// cosignersFile keeps the co-signers' keys a device first saw (constitution 8.5).
const cosignersFile = "cosigners.json"

// cosignerKeys makes nm's signed rights be checked against the co-signers' keys the device keeps:
// the first it saw are kept (0.69: from its first signed map, until invitations carry them), and
// a map that names others is checked against the kept ones all the same, and said ("" when it
// names the same, or has none).
func (a *runner) cosignerKeys(nm *api.NetMap) string {
	if nm.Signed == nil || len(nm.Signed.Keys) == 0 {
		return ""
	}
	path := filepath.Join(a.cfg.StateDir, cosignersFile)
	var kept []string
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &kept) == nil && len(kept) > 0 {
		if !slices.Equal(slices.Sorted(slices.Values(kept)), slices.Sorted(slices.Values(nm.Signed.Keys))) {
			nm.Signed.Keys = kept
			return "the map names other co-signers' keys than this device keeps: checked against its own"
		}
		return ""
	}
	b, _ := json.Marshal(nm.Signed.Keys)
	if err := writeAtomic(path, b); err != nil {
		a.cfg.Logf("keeping the co-signers' keys: %v", err)
	} else {
		a.cfg.Logf("co-signers' keys kept: %s", strings.Join(nm.Signed.Keys, ", "))
	}
	return ""
}
