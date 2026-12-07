package dns

import (
	"context"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestPeriodicResolutionReportsTheIPsItReplaces(t *testing.T) {
	t.Parallel()
	log := logrus.New()
	log.SetOutput(io.Discard)
	r := NewResolver(log)
	if err := r.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })

	// localhost was last seen at a stale address, and the cache entry has
	// since expired.
	stale := []string{"192.0.2.1"}
	r.updateCacheWithSeparatedIPs("localhost", stale, nil, stale)
	type change struct{ oldIPs, newIPs []string }
	changes := make(chan change, 1)
	r.StartPeriodicResolutionWithCallback(t.Context(), []string{"localhost"}, 10*time.Millisecond,
		func(_ context.Context, _ string, oldIPs, newIPs []string) {
			select {
			case changes <- change{oldIPs, newIPs}:
			default:
			}
		})
	r.cacheMu.Lock()
	r.cache["localhost"].ExpiresAt = time.Now().Add(-time.Second)
	r.cacheMu.Unlock()

	select {
	case c := <-changes:
		if !slices.Equal(c.oldIPs, stale) || !slices.Contains(c.newIPs, "127.0.0.1") {
			t.Errorf("localhost changed from %v to %v, want from %v to its addresses", c.oldIPs, c.newIPs, stale)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no change reported for localhost")
	}
}
