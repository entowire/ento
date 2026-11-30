package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
)

// Signed rights enforced (0.71; constitution 8.3): once a device's signed rights, which it
// verified, say its network enforces them (api.NetworkLeaf.Enforce), it keeps to that (a file in its
// state directory) until signed rights say otherwise, and takes its rights from them alone: each map
// becomes what they allow (rights.Enforce), and a map whose signed rights do not hold is not
// applied: the last one stays.

const enforceFile = "enforce"

// enforceSigned is the map to apply (ok false: none, the last one stays).
func (a *runner) enforceSigned(nm api.NetMap) (api.NetMap, bool) {
	path := filepath.Join(a.cfg.StateDir, enforceFile)
	a.mu.Lock()
	if !a.enforcingRead {
		_, err := os.Stat(path)
		a.enforcing, a.enforcingRead = err == nil, true
	}
	enforcing, last := a.enforcing, a.lastSigned
	a.mu.Unlock()
	if nm.Signed == nil {
		if enforcing {
			a.refuse(fmt.Sprintf("network map v%d: no signed rights, and this device takes its rights from them alone: not applied", nm.Version))
			return nm, false
		}
		return nm, true
	}
	a.cosignerKeys(&nm)
	got, net, _, problems, err := rights.SignedRights(nm, last)
	if err == nil && len(problems) > 0 {
		err = errors.New(strings.Join(problems, "; "))
	}
	if err != nil {
		if enforcing {
			a.refuse(fmt.Sprintf("network map v%d: its signed rights do not hold (%v): not applied", nm.Version, err))
			return nm, false
		}
		return nm, true
	}
	a.noteSigned(nm.Signed, net)
	switch {
	case net.Enforce && !enforcing:
		if err := writeAtomic(path, []byte("1\n")); err != nil {
			a.cfg.Logf("signed rights enforced: keeping it: %v", err)
		}
		a.cfg.Logf("the network's signed rights are enforced: this device takes its rights from them alone from now on")
		enforcing = true
	case !net.Enforce && enforcing:
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			a.cfg.Logf("signed rights no longer enforced: %v", err)
		}
		a.cfg.Logf("the network's signed rights are no longer enforced (they say so themselves)")
		enforcing = false
	}
	a.mu.Lock()
	a.enforcing, a.refused = enforcing, ""
	a.mu.Unlock()
	if !enforcing {
		return nm, true
	}
	return rights.Enforce(nm, got), true
}

// refuse logs why a map is not applied, once while the same reason holds (a control node's map comes
// every 25 s or so).
func (a *runner) refuse(why string) {
	a.mu.Lock()
	same := a.refused == why
	a.refused = why
	a.mu.Unlock()
	if !same {
		a.cfg.Logf("%s", why)
	}
}
