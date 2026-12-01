package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
)

// The kept map (constitution 2.7, 0.64): a device that cannot hear its control nodes keeps what it
// heard last, also when it starts again. Each map a control node sends is kept in the network's
// state directory, and an agent that starts applies it until a control node answers, if it is
// no older than keptMapLife. After the machine itself restarted (another boot ID), the person's
// rights ended (2.3): the device keeps its own and holds back what only its person's would allow
// (personRules.held), until a control node answers.

const (
	keptMapFile = "map.json"
	keptMapLife = 7 * 24 * time.Hour
)

// keptMap is what map.json holds: the map, when it came, and the boot it came in.
type keptMap struct {
	At     time.Time  `json:"at"` // by the device's clock
	BootID string     `json:"boot_id,omitempty"`
	Map    api.NetMap `json:"map"`
}

// keepMap writes the map a control node sent (the network's runners; a linked network's is not
// kept: its credential lasts minutes, 0.35.1). What only applies once (an update offered, a key
// rotation asked for) is left out. Its preshared keys are in it, as the device's key is in its
// state: the state directory is the agent's alone.
func (a *runner) keepMap(nm api.NetMap) {
	if a.linked() {
		return
	}
	nm.Update, nm.Self.RotateKey = nil, false
	b, err := json.Marshal(keptMap{At: time.Now().UTC(), BootID: bootID(), Map: nm})
	if err == nil {
		err = writeAtomic(filepath.Join(a.cfg.StateDir, keptMapFile), b)
	}
	if err != nil && !a.keepFailed {
		a.cfg.Logf("keeping the network map for a start without the control nodes: %v", err)
	}
	a.keepFailed = err != nil
}

// writeAtomic writes b to path through a temporary file (mode 0600).
func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// loadKeptMap reads the kept map, if there is one this device may still use at now: its own (its
// address), no older than keptMapLife. why says why not, for the log ("" when there is none).
func loadKeptMap(stateDir, address string, now time.Time) (k keptMap, ok bool, why string) {
	b, err := os.ReadFile(filepath.Join(stateDir, keptMapFile))
	if errors.Is(err, fs.ErrNotExist) {
		return k, false, ""
	}
	if err != nil {
		return k, false, err.Error()
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return k, false, "unreadable: " + err.Error()
	}
	switch age := now.Sub(k.At); {
	case k.Map.Self.Address != address:
		return k, false, "it is another address's (" + Printable(k.Map.Self.Address) + ")"
	case age < 0:
		return k, false, "it is from the future (" + k.At.Format(time.RFC3339) + "): the clock went back"
	case age > keptMapLife:
		return k, false, "it is from " + k.At.Format(time.RFC3339) + ", more than 7 days ago"
	}
	return k, true, ""
}

// restoreMap applies the kept map at start, before any control node answered. The runner's map
// version stays 0, so the first map a control node sends replaces it, whatever its version.
func (a *runner) restoreMap() {
	if a.linked() {
		return
	}
	k, ok, why := loadKeptMap(a.cfg.StateDir, a.st.Address.String(), time.Now())
	if !ok {
		if why != "" {
			a.cfg.Logf("network map kept from before: not used, %s", why)
		}
		return
	}
	held := k.Map.Self.PersonActive && k.BootID != bootID()
	a.mu.Lock()
	// The control nodes as the state has them: it is newer than the kept map where they moved since
	// (moved.go writes the state, not the map), and apply would otherwise put the old ones back.
	k.Map.Controls = slices.Clone(a.st.Controls)
	if a.st.RecordDomain != "" {
		k.Map.RecordDomain = a.st.RecordDomain
	}
	a.held, a.keptFrom = held, k.At
	a.raw = k.Map
	a.mu.Unlock()
	// Its signed rights name the co-signers, whom the device keeps tunnels with and asks while no
	// control node answers (fresh.go, constitution 8.6).
	if k.Map.Signed != nil {
		a.cosignerKeys(&k.Map)
		if _, net, _, _, err := rights.SignedRights(k.Map, nil); err == nil {
			a.noteSigned(k.Map.Signed, net)
		}
	}
	if err := a.apply(k.Map); err != nil {
		a.cfg.Logf("network map kept from %s: %v", k.At.Format(time.RFC3339), err)
		a.mu.Lock()
		a.held, a.keptFrom = false, time.Time{}
		a.mu.Unlock()
		return
	}
	note := ""
	if held {
		note = "; the machine restarted since, so its person's rights are held back"
	}
	a.cfg.Logf("network map kept from %s applied until a control node answers: %d peers%s", k.At.Format(time.RFC3339), len(k.Map.Peers), note)
	go a.announce()
}

// heard ends the kept map's time: a control node answered with a map (called before applying
// it).
func (a *runner) heard() {
	a.mu.Lock()
	was := !a.keptFrom.IsZero()
	a.held, a.keptFrom = false, time.Time{}
	a.mu.Unlock()
	if was {
		a.cfg.Logf("a control node answered: its network map replaces the kept one")
	}
}

// KeptCosigners are the co-signers as nodes (0.72) that the kept map's signed rights name, for
// ento status to tell their tunnels from peers': what the device verified when it took the map,
// read again without checking, in the order of their addresses (nil when there is no kept map).
func KeptCosigners(stateDir string) []api.CosignerNode {
	b, err := os.ReadFile(filepath.Join(stateDir, keptMapFile))
	if err != nil {
		return nil
	}
	var k keptMap
	if json.Unmarshal(b, &k) != nil || k.Map.Signed == nil {
		return nil
	}
	nodes := rights.Nodes(k.Map.Signed)
	slices.SortStableFunc(nodes, func(a, b api.CosignerNode) int {
		x, _ := netip.ParseAddr(a.Address)
		y, _ := netip.ParseAddr(b.Address)
		return x.Compare(y)
	})
	return nodes
}
