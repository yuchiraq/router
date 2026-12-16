package storage

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestDecisionReportsOnlyTriggeringRequestAndWindow(t *testing.T) {
	t.Setenv("IP_AUTO_BAN_HITS", "2")
	t.Setenv("IP_AUTO_BAN_WINDOW_SEC", "67")
	const ip = "192.0.2.42"
	var events []BanEvent
	s := NewIPReputationStoreWithSink(filepath.Join(t.TempDir(), "ips.json"), func(e BanEvent) { events = append(events, e) })
	now := time.Now()
	s.nowFn = func() time.Time { return now }
	for i := range 2 {
		if d := s.MarkSuspiciousWithDecision(ip, "unknown host"); d != (BanDecision{}) {
			t.Fatalf("triggered on single request %d: %+v", i, d)
		}
		if i == 0 {
			now = now.Add(67 * time.Second)
		}
	}
	const workers = 16
	var wg sync.WaitGroup
	out := make(chan BanDecision, workers)
	for range workers {
		wg.Go(func() { out <- s.MarkSuspiciousWithDecision(ip, "suspicious path probe") })
	}
	wg.Wait()
	close(out)
	if len(events) != 1 || events[0].Hits != 3 || events[0].At != now.UTC() {
		t.Fatalf("expected one ban after three total observations, got %+v", events)
	}
	triggers := 0
	for d := range out {
		if !d.Until.Equal(events[0].Until) {
			t.Fatal(d)
		}
		if d.Triggered {
			triggers++
			if d.At != events[0].At || d.WindowHits != 2 || d.WindowSec != 67 {
				t.Fatal(d)
			}
		} else if !d.At.IsZero() || d.WindowHits != 0 || d.WindowSec != 0 {
			t.Fatalf("unrelated request attributed to ban: %+v", d)
		}
	}
	if triggers != 1 {
		t.Fatalf("expected exactly one trigger, got %d", triggers)
	}
}
