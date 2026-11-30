package control

import (
	"flag"
	"fmt"
	"os"
	"sync"
	"testing"

	"entowire.com/ento/internal/api"
	"entowire.com/ento/internal/rights"
	"entowire.com/ento/internal/store"
)

// TestMain checks every map the tests make: the device, deciding its peers' rights itself from the
// map's rights (rights.Check), must decide what the map says.
func TestMain(m *testing.M) {
	var mu sync.Mutex
	var diffs []string
	checked := 0
	mapBuilt = func(self store.Peer, nm api.NetMap) {
		mu.Lock()
		if nm.Rights != nil && len(nm.Peers) > 0 {
			checked++
		}
		mu.Unlock()
		if d := rights.Check(nm); d != "" {
			mu.Lock()
			diffs = append(diffs, fmt.Sprintf("%s (v%d): %s", self.Hostname, nm.Version, d))
			mu.Unlock()
		}
	}
	code := m.Run()
	if code == 0 && checked == 0 && !testing.Short() && flag.Lookup("test.run").Value.String() == "" {
		fmt.Fprintln(os.Stderr, "no map with peers and rights was checked")
		code = 1
	}
	if os.Getenv("ENTO_RIGHTS_CHECKED") != "" {
		fmt.Fprintf(os.Stderr, "%d maps checked\n", checked)
	}
	if len(diffs) > 0 {
		fmt.Fprintf(os.Stderr, "%d maps whose rights a device decides otherwise:\n", len(diffs))
		for i, d := range diffs {
			if i == 20 {
				fmt.Fprintf(os.Stderr, "  ...\n")
				break
			}
			fmt.Fprintf(os.Stderr, "  %s\n", d)
		}
		code = 1
	}
	os.Exit(code)
}
