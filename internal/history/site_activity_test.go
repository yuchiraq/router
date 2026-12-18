package history

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSiteActivityCountsDirectVisitsOnExactRoutes(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	begin, alert := now.Add(-24*time.Hour), now.Add(-time.Hour)
	const blog, shop = "blog.example.org", "shop.example.org"
	v := Visit{IP: "192.0.2.1", Domain: "BLOG.example.org.:443", Known: true, At: begin, Path: "/wp-login.php", Outcome: "served", Status: 503}
	s.RecordVisit(v)
	v.At, v.Outcome, v.Status = begin.Add(-time.Nanosecond), "probe", 403
	s.RecordVisit(v) // Before the window.
	v.At = now.Add(time.Nanosecond)
	s.RecordVisit(v) // After the window.
	v.At, v.BanAt, v.Path = alert, alert, "/.env.local"
	s.RecordVisit(v)
	v.IP, v.Outcome, v.Path = "2001:db8::1", "blocked", "/WP-LOGIN.php?key=private-value"
	s.RecordVisit(v)
	v.At, v.Outcome, v.Path, v.Status = now, "served", "/wp-admin-guide", 200
	s.RecordVisit(v) // Ordinary traffic contributes to site totals and Last.
	v.Domain, v.Path = shop, "/wp-content/plugins/private-value"
	s.RecordVisit(v)
	v.Domain = "old." + shop
	s.RecordVisit(v) // Matching suffix is insufficient.
	v.Domain, v.Known = shop, false
	s.RecordVisit(v) // Matching Host but no route at the time.
	v.Known, v.Imported, v.source = true, true, []byte("private-value")
	s.RecordVisit(v) // Historical journal import.

	got, err := s.SiteActivity(t.Context(), []string{blog, "BLOG.example.org.", "Shop.example.org:80", "empty.test", "bad/*"}, now)
	want := map[string]SiteActivity{
		blog: {Count: 4, ClientErrors: 2, ServerErrors: 1, Blocked: 1, Suspicious: 1, Triggers: 1, Last: now,
			Signals: []VisitSignal{
				{Kind: "wp-login", Count: 2, ClientErrors: 1, ServerErrors: 1, Blocked: 1, Last: alert},
				{Kind: "env", Count: 1, ClientErrors: 1, Suspicious: 1, Triggers: 1, Last: alert},
			}},
		shop:         {Count: 1, Last: now, Signals: []VisitSignal{{Kind: "wp-plugins", Count: 1, Last: now}}},
		"empty.test": {Signals: []VisitSignal{}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v (%v), want %+v", got, err, want)
	}
	data, err := json.Marshal(got)
	if err != nil || strings.Contains(string(data), "/") || strings.Contains(string(data), "private-value") ||
		strings.Contains(string(data), "192.0.2.1") || strings.Contains(string(data), "2001:db8::1") {
		t.Fatal("private data in site summary", err)
	}
}

func TestSiteActivityUnavailableDiffersFromNoVisits(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now()
	if got, err := s.SiteActivity(t.Context(), nil, now); err != nil || got == nil || len(got) != 0 {
		t.Fatal("unexpected empty selection", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := s.SiteActivity(ctx, []string{"example.org"}, now); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation returned a site summary", got, err)
	}
}
