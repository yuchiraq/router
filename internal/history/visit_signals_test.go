package history

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestVisitSignalsFollowFiltersAcrossPages(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	const ip, host = "192.0.2.34", "blog.example.org"
	now := time.Now().UTC()
	v := Visit{IP: ip, Domain: host, At: now.Add(-time.Hour), Known: true, Path: "/wp-login.php", Method: "GET", Outcome: "probe", Status: 404}
	for range VisitPage {
		s.RecordVisit(v)
	}
	v.At = now.Add(-time.Minute)
	v.BanAt, v.Status = v.At, 403
	s.RecordVisit(v)
	v.BanAt = time.Time{}
	v.At, v.Outcome = now, "blocked"
	s.RecordVisit(v)
	v.Domain, v.Outcome, v.Status = "shop.example.org", "served", 503
	s.RecordVisit(v)
	v.Domain, v.Outcome = host, "unknown"
	s.RecordVisit(v) // Same host but no matching rule.
	v.At, v.Outcome = now.Add(-48*time.Hour), "served"
	s.RecordVisit(v)
	v.At, v.IP = now, "192.0.2.3"
	s.RecordVisit(v)

	all := VisitSignal{Kind: "wp-login", Count: VisitPage + 3, FirstIndex: 1, Last: now, ClientErrors: VisitPage + 2,
		ServerErrors: 1, Suspicious: VisitPage + 1, Triggers: 1, Blocked: 1}
	selected := all
	selected.Count--
	selected.ServerErrors = 0
	for _, tc := range []struct {
		filter string
		domain *string
		known  *bool
		want   []VisitSignal
	}{
		{"all", nil, nil, []VisitSignal{all}},
		{"", new("BLOG.example.ORG.:443"), nil, []VisitSignal{selected}},
		{"suspicious", nil, nil, []VisitSignal{{Kind: "wp-login", Count: VisitPage + 1, FirstIndex: 1, ClientErrors: VisitPage + 1, Suspicious: VisitPage + 1, Triggers: 1, Last: now.Add(-time.Minute)}}},
		{"trigger", new(host), new(true), []VisitSignal{{Kind: "wp-login", Count: 1, ClientErrors: 1, Suspicious: 1, Triggers: 1, Last: now.Add(-time.Minute)}}},
		{"blocked", new(host), new(true), []VisitSignal{{Kind: "wp-login", Count: 1, ClientErrors: 1, Blocked: 1, Last: now}}},
		{"all", new(host), new(false), []VisitSignal{}},
		{"all", new("absent.example.org"), new(true), []VisitSignal{}},
	} {
		for _, offset := range []int{0, VisitPage, VisitPage * 2} {
			q := VisitFilter{IP: "::ffff:" + ip, Days: 1, Offset: offset, Domain: tc.domain, Known: tc.known, Filter: tc.filter}
			page := readVisits(t, s, q, now)
			if !reflect.DeepEqual(page.Signals, tc.want) {
				t.Fatalf("filter=%s offset=%d signals=%+v want=%+v", tc.filter, offset, page.Signals, tc.want)
			}
		}
	}
}

func TestSignalIndexIncludesUnmarkedAndUnknownVisits(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	v := Visit{IP: "192.0.2.1", Domain: "a.test", Known: true, At: now, Method: "GET", Path: "/wp-login.php", Outcome: "probe"}
	s.RecordVisit(v)
	v.Path, v.Outcome = "/", "served"
	for range VisitPage {
		s.RecordVisit(v)
	}
	v.Outcome = "unknown"
	s.RecordVisit(v)
	q := VisitFilter{IP: v.IP, Days: 1}
	page := readVisits(t, s, q, now)
	if len(page.Signals) != 1 || page.Signals[0].FirstIndex != VisitPage+1 {
		t.Fatal("index must count all newer IDs, across pages", page.Signals)
	}
	q.Offset = page.Signals[0].FirstIndex
	next := readVisits(t, s, q, now)
	if len(next.Visits) != 1 || next.Visits[0].Outcome != "probe" || !reflect.DeepEqual(next.Signals, page.Signals) {
		t.Fatal("wrong jump target", next)
	}
	q.Known = new(true)
	if got := readVisits(t, s, q, now); len(got.Signals) != 1 || got.Signals[0].FirstIndex != VisitPage {
		t.Fatal("wrong filtered index", got.Signals)
	}
}

func TestVisitSignalsOnlyUseRedactedPathsAndRecordedDecisions(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	const ip = "2001:db8::1"
	base := Visit{IP: ip, Domain: "blog.example.org", Known: true, At: now, Method: "GET"}
	want := make(map[string]VisitSignal)
	cases := []struct {
		path, outcome, kind string
		status              int
	}{
		{"/old/WP-ADMIN/", "probe", "wp-admin", 401},
		{"/wp-login.php", "probe", "wp-login", 200},
		{"/xmlrpc.php?token=private-test", "served", "wp-xmlrpc", 503},
		{"/wp-content/plugins/private-test/login", "served", "wp-plugins", 200},
		{"/.env.local", "probe", "env", 404},
		{"/app/.git/HEAD", "probe", "git", 403},
		{"/adminer.php", "probe", "db-admin", 500},
		{"/phpMyAdmin", "probe", "db-admin", 401},
		{"/etc/passwd", "probe", "system", 404},
		{"/~", "probe", "other-probe", 0},
		{"/.env", "served", "", 200},
		{"/.git/HEAD", "blocked", "", 403},
		{"/wp-content/themes", "served", "", 200},
		{"/wp-content/plugins-suffix", "served", "", 404},
		{"/wp-admin-guide", "served", "", 200},
		{"/login?next=/wp-login.php", "served", "", 200},
		{"/xmlrpc.php.old", "served", "", 200},
		{"/wp-json", "served", "", 200},
	}
	for i, tc := range cases {
		v := base
		v.Path, v.Outcome, v.Status = tc.path, tc.outcome, tc.status
		s.RecordVisit(v)
		if tc.kind == "" {
			continue
		}
		c := want[tc.kind]
		c.Kind, c.Last = tc.kind, now
		c.FirstIndex = len(cases) - i // Equal timestamps, newest ID first, one more row below.
		c.Count++
		if tc.outcome == "probe" {
			c.Suspicious++
		}
		switch tc.status / 100 {
		case 4:
			c.ClientErrors++
		case 5:
			c.ServerErrors++
		}
		want[tc.kind] = c
	}
	v := base
	v.Path, v.Outcome, v.Status = "/WP-content/plugins/private-test", "blocked", 403
	v.Imported, v.source = true, []byte("cursor-private-test")
	s.RecordVisit(v)
	want["wp-plugins"] = VisitSignal{Kind: "wp-plugins", Count: 2, Blocked: 1, Last: now}
	page := readVisits(t, s, VisitFilter{IP: ip, Days: 1}, now)
	data, err := json.Marshal(page.Signals)
	if err != nil || strings.Contains(string(data), "private-test") || strings.Contains(string(data), "/") {
		t.Fatal("signal metadata leaked raw data", err)
	}
	for _, sig := range page.Signals {
		if sig != want[sig.Kind] {
			t.Fatalf("signal %+v, want %+v", sig, want[sig.Kind])
		}
		delete(want, sig.Kind)
	}
	if len(want) != 0 {
		t.Fatal("missing signals", want)
	}
}
