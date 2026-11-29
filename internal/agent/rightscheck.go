package agent

import (
	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
)

// checkRights decides the map's peers' rights from what it says they were decided from, and says
// where that differs (rights.Check, 0.65): in the log when it changes, and at each check-in. It
// changes nothing the device does.
func (a *runner) checkRights(nm api.NetMap) {
	d := rights.Check(nm)
	a.mu.Lock()
	was := a.rightsCheck
	a.rightsCheck = d
	a.mu.Unlock()
	switch {
	case d != "" && d != was:
		a.cfg.Logf("rights decided here differ from the network map v%d: %s", nm.Version, d)
	case d == "" && was != "":
		a.cfg.Logf("rights decided here agree with the network map v%d again", nm.Version)
	}
}
