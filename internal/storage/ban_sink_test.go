package storage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestBanSinkTransitions(t *testing.T) {
	const ip = "192.0.2.1"
	var got []BanEvent
	sink := func(e BanEvent) { got = append(got, e) }
	s := NewIPReputationStoreWithSink(filepath.Join(t.TempDir(), "ips.json"), sink)
	start := time.Date(2026, 2, 1, 13, 30, 0, 0, time.FixedZone("local", 3*3600))
	now := start
	s.nowFn = func() time.Time { return now }
	s.autoBanHits = 2
	s.Ban("::1")
	s.MarkSuspicious("::ffff:192.0.2.1", "unknown host")
	s.MarkSuspicious(ip, "suspicious path probe")
	s.MarkSuspicious(ip, "ignored")
	now = start.Add(time.Minute)
	if !s.Ban(ip) || s.Ban(ip) || s.Remove(ip) {
		t.Fatal("manual replacement or duplicate ban failed")
	}
	now = start.Add(2 * time.Minute)
	if !s.Unban(ip) || s.Unban(ip) || !s.Remove(ip) {
		t.Fatal("failed to lift ban and delete observation")
	}
	NewIPReputationStoreWithSink(s.path, sink)
	want := []BanEvent{
		{IP: ip, Kind: "auto", At: start.UTC(), Until: start.UTC().Add(autoBanDuration), Hits: 2, Reason: "suspicious path probe"},
		{IP: ip, Kind: "manual", At: start.UTC().Add(time.Minute), Hits: 2, Reason: "manual ban"},
		{IP: ip, Kind: "unban", At: now.UTC(), Hits: 2},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	data, err := json.Marshal(got[1])
	if err != nil || string(data) != `{"ip":"192.0.2.1","kind":"manual","at":"2026-02-01T10:31:00Z","hits":2,"reason":"manual ban","imported":false}` {
		t.Fatalf("unexpected manual event JSON %s (%v)", data, err)
	}
}

func TestBanSinkImportAndDowntimeExpiry(t *testing.T) {
	const manual, auto, old = "192.0.2.2", "2001:db8::3", "192.0.2.4"
	path := filepath.Join(t.TempDir(), "ips.json")
	now := time.Now().UTC()
	past := now.Add(-reputationRetention - time.Hour)
	data, err := json.Marshal(ipReputationData{Entries: map[string]*SuspiciousIP{
		manual:             {Banned: true, Reason: "private token"},
		"::ffff:192.0.2.2": {Banned: true, AutoBanned: true, BannedAt: now},
		auto:               {Banned: true, AutoBanned: true, BannedAt: now, Reason: "unknown host", Count: 3},
		old:                {Banned: true, AutoBanned: true, BannedAt: past, Reason: "/some/private/path", Count: 4, LastSeen: past},
		"192.0.2.5":        {LastSeen: now, Count: 1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	active := []BanEvent{
		{IP: manual, Kind: "manual", Reason: "manual ban", Imported: true},
		{IP: auto, Kind: "auto", At: now, Until: now.Add(autoBanDuration), Hits: 3, Reason: "unknown host", Imported: true},
	}
	for load := 1; load <= 2; load++ {
		var got []BanEvent
		s := NewIPReputationStoreWithSink(path, func(e BanEvent) { got = append(got, e) })
		s.Cleanup()
		if !s.IsBanned(manual) || !s.IsBanned(auto) || s.IsBanned(old) || s.LastError() != "" {
			t.Fatalf("invalid restored state on load %d (%s)", load, s.LastError())
		}
		want := active
		if load == 1 {
			want = append(want,
				BanEvent{IP: old, Kind: "auto", At: past, Until: past.Add(autoBanDuration), Hits: 4, Reason: "other", Imported: true},
				BanEvent{IP: old, Kind: "expired", At: past.Add(autoBanDuration), Hits: 4},
			)
		}
		if len(got) != len(want) {
			t.Fatalf("wrong event count on load %d: %+v", load, got)
		}
		for _, e := range want {
			if !slices.Contains(got, e) {
				t.Fatalf("missing %+v on load %d: %+v", e, load, got)
			}
		}
		if load == 1 && got[len(got)-1].Kind != "expired" {
			t.Fatal("expiration delivered before restored ban")
		}
	}
}

func TestBanSinkExpiryOnce(t *testing.T) {
	const ip = "192.0.2.6"
	for _, action := range []string{"cleanup", "check", "list", "new hit", "manual ban", "unban", "remove"} {
		t.Run(action, func(t *testing.T) {
			var got []BanEvent
			s := NewIPReputationStoreWithSink(filepath.Join(t.TempDir(), "ips.json"), func(e BanEvent) { got = append(got, e) })
			now := time.Now().UTC()
			s.nowFn = func() time.Time { return now }
			s.autoBanHits = 1
			_, until := s.MarkSuspicious(ip, "private token")
			now = until
			s.MatchAddresses([]string{ip})
			if len(got) != 1 || got[0].Reason != "other" {
				t.Fatalf("raw reason or extra event on read: %+v", got)
			}
			want := []BanEvent{got[0], {IP: ip, Kind: "expired", At: until, Hits: 1}}
			switch action {
			case "cleanup":
				now = now.Add(time.Hour)
				s.Cleanup()
			case "check":
				s.IsBanned(ip)
			case "list":
				s.List()
			case "new hit":
				s.MarkSuspicious(ip, "unknown host")
				want = append(want, BanEvent{IP: ip, Kind: "auto", At: now, Until: now.Add(autoBanDuration), Hits: 2, Reason: "unknown host"})
			case "manual ban":
				s.Ban(ip)
				want = append(want, BanEvent{IP: ip, Kind: "manual", At: now, Hits: 1, Reason: "manual ban"})
			case "unban":
				s.Unban(ip)
			case "remove":
				s.Remove(ip)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			s.List()
			s.IsBanned(ip)
			s.Cleanup()
			if !slices.Equal(got, want) {
				t.Fatalf("extra events on subsequent checks: %+v", got)
			}
		})
	}
}
