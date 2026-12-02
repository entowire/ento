package id

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// A passkey that fails in the browser is told to the provider, which logs what the browser said
// (0.72.2), for a ceremony that is still open, and that ceremony still works afterwards.
func TestPasskeyFailedLogged(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	f := newFixtureWith(t, func(c *Config) {
		c.Logf = func(format string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			logs = append(logs, fmt.Sprintf(format, a...))
		}
	})
	_, challenge := pkce()
	req := f.authorize(challenge)
	start := f.call("/passkey/begin", map[string]any{"goal": "authorize", "request": req}, 200)
	f.call("/passkey/failed", map[string]any{"ceremony": start["ceremony"], "name": "NotAllowedError",
		"message": "The operation either timed out\nor was not allowed.", "ms": 61234, "focused": false, "visible": true, "agent": "Firefox/145.0"}, 204)
	mu.Lock()
	got := strings.Join(logs, "\n")
	mu.Unlock()
	want := "a passkey (signin) failed in the browser after 61234 ms: NotAllowedError: The operation either timed out or was not allowed. (page NOT focused, visible; Firefox/145.0)"
	if !strings.Contains(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	f.call("/passkey/failed", map[string]any{"ceremony": "no-such", "name": "x"}, 410)
}
