package history

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func readVisits(t *testing.T, s *Store, q VisitFilter, now time.Time) VisitPageData {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p, err := s.Visits(ctx, q, now)
	if err != nil || p.Missed != 0 || p.Limit != VisitPage || p.Offset != q.Offset || p.Days != q.Days || p.Domains == nil || p.Visits == nil || p.Bans == nil {
		t.Fatalf("incomplete visit page: %+v (%v)", p, err)
	}
	return p
}

func TestVisitsExactIPAndBanFilters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	s := openTestStore(t, dir)
	now := time.Now().UTC()
	const ip, other, host = "192.0.2.1", "192.0.2.12", "site.example.org"
	trigger := now.Add(-time.Hour)
	s.Record(Event{IP: ip, Kind: "auto", At: trigger, Reason: "unknown host", Hits: 8, Until: trigger.Add(24 * time.Hour)})
	s.Record(Event{IP: ip, Kind: "check", Domain: "unrelated.example", At: trigger})
	s.Record(Event{IP: other, Kind: "manual", At: trigger})
	v := Visit{IP: "::ffff:" + ip, At: now.Add(-2 * time.Hour), Domain: "SITE.example.org.:443", Known: true, Method: "GET", Path: "/login", Status: 200, Outcome: "served"}
	s.RecordVisit(v)
	v.Domain = "api.example.org"
	v.At = now.Add(-90 * time.Minute)
	v.Outcome = "probe"
	s.RecordVisit(v)
	// The same Host can have matched a rule on one request and no rule on another.
	v.Domain = host
	v.At = trigger.Add(-time.Millisecond)
	v.Outcome = "unknown"
	v.Status = 404
	v.BanAt = trigger
	v.WindowHits, v.WindowSec = 3, 120
	s.RecordVisit(v)
	v.Outcome = "blocked"
	v.At = now
	v.Status = 403
	s.RecordVisit(v) // A subsequent blocked request must lose stale trigger metadata.
	v.IP = other
	s.RecordVisit(v)
	v.IP = ip
	v.At = now.Add(-2 * 24 * time.Hour)
	v.Domain = "past.example.org"
	s.RecordVisit(v)
	// Closing without a read must still commit both queues.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	traffic, dropped, err := s.Traffic(t.Context(), now.Add(-24*time.Hour))
	if err != nil || dropped != 0 || len(traffic) != 2 || traffic[other] == nil || traffic[other].Count != 1 {
		t.Fatalf("wrong traffic counters: %+v, dropped=%d (%v)", traffic, dropped, err)
	}
	want := Traffic{Count: 4, Blocked: 1, Suspicious: 2, Triggers: 1, Last: now, Targets: []string{host, "api.example.org"}}
	if !reflect.DeepEqual(traffic[ip], &want) {
		t.Fatalf("traffic: %+v, want %+v", traffic[ip], want)
	}
	full := readVisits(t, s, VisitFilter{IP: ip, Days: 1}, now)
	if full.Total != 4 || len(full.Domains) != 3 || len(full.Bans) != 1 || full.Bans[0].At != trigger || full.Bans[0].Kind != "auto" {
		t.Fatalf("wrong request or ban groups: %+v", full)
	}
	if full.Domains[0].Domain != host || !full.Domains[0].Known || full.Domains[0].Count != 2 || full.Domains[0].Blocked != 1 ||
		full.Domains[2].Known || full.Domains[2].Domain != host || full.Domains[2].Triggers != 1 {
		t.Fatalf("domain match status lost: %+v", full.Domains)
	}
	for _, tc := range []struct {
		filter   string
		name     *string
		known    *bool
		outcomes []string
	}{
		{"all", nil, nil, []string{"blocked", "unknown", "probe", "served"}},
		{"", new("Site.Example.Org:443"), new(true), []string{"blocked", "served"}},
		{"suspicious", nil, nil, []string{"unknown", "probe"}},
		{"trigger", new(host), new(false), []string{"unknown"}},
		{"blocked", nil, nil, []string{"blocked"}},
		{"blocked", nil, new(false), nil},
		{"trigger", nil, new(true), nil},
	} {
		p := readVisits(t, s, VisitFilter{IP: "::ffff:" + ip, Days: 1, Domain: tc.name, Known: tc.known, Filter: tc.filter}, now)
		if p.IP != ip || p.Total != len(tc.outcomes) || len(p.Visits) != p.Total || !reflect.DeepEqual(p.Domains, full.Domains) || !slices.Equal(p.Bans, full.Bans) {
			t.Fatalf("unstable graph on filter %q: %+v", tc.filter, p)
		}
		for i, item := range p.Visits {
			if item.IP != ip || item.Outcome != tc.outcomes[i] || item.Imported {
				t.Fatalf("unexpected request: %+v", item)
			}
			if item.Outcome == "unknown" {
				if item.Known || item.BanAt != trigger || item.WindowHits != 3 || item.WindowSec != 120 || item.Status != 404 {
					t.Fatalf("incorrect trigger: %+v", item)
				}
			} else if !item.BanAt.IsZero() || item.WindowHits != 0 || item.WindowSec != 0 {
				t.Fatalf("non-trigger attributed to a ban: %+v", item)
			}
		}
	}
	if p := readVisits(t, s, VisitFilter{IP: ip, Days: 7}, now); p.Total != 5 {
		t.Fatal("old visit missing", p)
	}
}

func TestVisitsStablePagingAndRedaction(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	// Identical timestamps should not reorder results between pages.
	const ip = "2001:db8::11"
	for i := range VisitPage + 4 {
		s.RecordVisit(Visit{IP: "2001:0db8:0::11", At: now, Method: "private-method", Domain: "bad/secret", Known: true, Path: "/api/private-email?token=secret", Status: 200 + i, Outcome: "served"})
	}
	q := VisitFilter{IP: ip, Days: 1, Domain: new(""), Known: new(false)}
	for _, offset := range []int{0, VisitPage, VisitPage + 4} {
		q.Offset = offset
		p := readVisits(t, s, q, now)
		if p.Total != VisitPage+4 || len(p.Visits) != min(VisitPage, p.Total-offset) {
			t.Fatalf("page %d: %+v", offset, p)
		}
		for i, v := range p.Visits {
			if v.IP != ip || v.Status != 200+p.Total-1-offset-i || v.Path != "/api/~" || v.Method != "OTHER" || v.Known || v.Domain != "" {
				t.Fatalf("visit out of order or not redacted: %+v", v)
			}
		}
	}
	var leaked int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM visits WHERE instr(method||path||domain,'private') OR instr(method||path||domain,'secret')").Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("sensitive values in SQLite: %d (%v)", leaked, err)
	}
}

func TestVisitsRejectMalformedRequestsAndExpiredRecords(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	const ip = "192.0.2.7"
	for _, v := range []Visit{
		{IP: ip, At: now, Outcome: "garbage"},
		{IP: ip, At: now.Add(-retention - time.Hour), Outcome: "served"},
		{IP: ip, At: now.Add(time.Hour), Outcome: "served"},
		{IP: ip, At: now, Outcome: "served", Imported: true},
	} {
		s.RecordVisit(v)
	}
	for _, bad := range []string{"", "localhost", "192.0.2.0/24", "192.0.2.7:82", "::ffff:0.0.0.0", "ff02::1", "fe80::a%zone"} {
		s.RecordVisit(Visit{IP: bad, At: now, Outcome: "served"})
		if _, err := s.Visits(t.Context(), VisitFilter{IP: bad, Days: 1}, now); !errors.Is(err, ErrVisitFilter) {
			t.Errorf("accepted IP %q (%v)", bad, err)
		}
	}
	for _, q := range []VisitFilter{
		{IP: ip, Days: -1}, {IP: ip, Days: Days + 1}, {IP: ip, Days: 1, Offset: -1}, {IP: ip, Days: 1, Domain: new("bad/path")}, {IP: ip, Days: 1, Filter: "bad"},
	} {
		if _, err := s.Visits(t.Context(), q, now); !errors.Is(err, ErrVisitFilter) {
			t.Errorf("accepted filter %+v (%v)", q, err)
		}
	}
	traffic, _, err := s.Traffic(t.Context(), time.Time{})
	if err != nil || len(traffic) != 0 {
		t.Fatal("unexpected saved requests", traffic, err)
	}
	s.RecordVisit(Visit{IP: ip, At: now, Path: "/", Method: "POST", Status: 999, Outcome: "cancelled"})
	s.RecordVisit(Visit{IP: ip, At: now, Path: "/", Method: "GET", Status: 404, Outcome: "unknown", BanAt: now})
	if p := readVisits(t, s, VisitFilter{IP: ip, Days: 1}, now); len(p.Visits) != 2 || p.Visits[1].Status != 0 {
		t.Fatal("invalid HTTP status retained", p)
	}
	if err := pruneVisits(s.db, now.Add(retention+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p := readVisits(t, s, VisitFilter{IP: ip, Days: Days}, now); p.Total != 0 {
		t.Fatal("expired rows not pruned")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.RecordVisit(Visit{IP: ip, At: now, Outcome: "served"})
	if _, err := s.Visits(t.Context(), VisitFilter{IP: ip, Days: 1}, now); !errors.Is(err, sql.ErrConnDone) {
		t.Fatalf("closed journal read: %v", err)
	}
}
