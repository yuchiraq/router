package storage

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"testing"
	"time"
)

func TestMatchAddressesExactAndMinimal(t *testing.T) {
	s := NewIPReputationStore(filepath.Join(t.TempDir(), "ips.json"))
	now := time.Date(2026, 9, 1, 15, 0, 0, 0, time.FixedZone("local", 3*3600))
	s.nowFn = func() time.Time { return now }
	s.autoBanHits = 3
	s.MarkSuspicious("192.0.2.1", "sensitive reason")
	s.MarkSuspicious("::ffff:192.0.2.1", "/private/path")
	s.MarkSuspicious("2001:db8::ab", "private token")
	s.MarkSuspicious("192.0.2.2", "unrelated")

	got := s.MatchAddresses([]string{
		"::FFFF:c000:201", " 192.0.2.1 ", "2001:0DB8:0:0:0:0:0:AB",
		"192.0.2.2:443", "192.0.2.2/32", "192.0.2.20", "192.0.2.3",
	})
	want := map[string]IPMatch{
		"192.0.2.1":    {Hits: 2, LastSeen: now.UTC()},
		"2001:db8::ab": {Hits: 1, LastSeen: now.UTC()},
	}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := s.MatchAddresses([]string{"2001:db8::ab%eth0", "192.0.2.2.example", "example.org", ""}); len(got) != 0 {
		t.Fatalf("matched a non-address or scoped address: %v", got)
	}
	data, err := json.Marshal(got["192.0.2.1"])
	if err != nil || string(data) != `{"hits":2,"lastSeen":"2026-09-01T12:00:00Z","banned":false,"autoBanned":false}` {
		t.Fatalf("unexpected report content %s, error %v", data, err)
	}
}

func TestMatchAddressesExpiryIsReadOnly(t *testing.T) {
	s := NewIPReputationStore(filepath.Join(t.TempDir(), "ips.json"))
	seen := time.Now().UTC()
	now := seen
	s.nowFn = func() time.Time { return now }
	s.autoBanHits = 1
	const ip = "198.51.100.6"
	_, expiry := s.MarkSuspicious(ip, "probe")
	initial := *s.entries[ip]
	dirty := s.dirty
	want := IPMatch{Hits: 1, LastSeen: seen, Banned: true, AutoBanned: true}
	now = expiry.Add(-time.Nanosecond)
	if got := s.MatchAddresses([]string{ip})[ip]; got != want {
		t.Fatalf("active ban: %v", got)
	}
	now = expiry
	want.Banned, want.AutoBanned = false, false
	if got := s.MatchAddresses([]string{ip})[ip]; got != want {
		t.Fatalf("observation missing or ban still shown at expiry: %v", got)
	}
	now = seen.Add(reputationRetention)
	if got := s.MatchAddresses([]string{ip}); len(got) != 0 {
		t.Fatalf("retained expired observation: %v", got)
	}
	if entry := s.entries[ip]; entry == nil || *entry != initial || s.dirty != dirty {
		t.Fatal("reading matches changed the stored entry")
	}
}

func TestMatchAddressesManualBans(t *testing.T) {
	s := NewIPReputationStore(filepath.Join(t.TempDir(), "ips.json"))
	now := time.Now().UTC()
	s.nowFn = func() time.Time { return now }
	s.autoBanHits = 1
	const manual, observed = "203.0.113.1", "203.0.113.2"
	s.Ban(manual)
	s.MarkSuspicious(observed, "probe")
	s.Ban(observed)
	got := s.MatchAddresses([]string{manual, observed})
	data, err := json.Marshal(got[manual])
	if err != nil || string(data) != `{"hits":0,"banned":true,"autoBanned":false}` {
		t.Fatalf("manual ban reported as traffic: %s (%v)", data, err)
	}
	if got[observed] != (IPMatch{Hits: 1, LastSeen: now, Banned: true}) {
		t.Fatalf("manual ban lost observations or kept automatic status: %v", got[observed])
	}
	s.Unban(manual)
	if len(s.MatchAddresses([]string{manual})) != 0 {
		t.Fatal("lifted manual ban without observations is not a match")
	}
	now = now.Add(reputationRetention)
	if !s.MatchAddresses([]string{observed})[observed].Banned {
		t.Fatal("active manual ban removed by observation retention")
	}
}
