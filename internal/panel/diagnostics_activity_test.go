package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/history"
	"router/internal/inventory"
	"router/internal/storage"
)

func TestSiteActivityScopeAndCache(t *testing.T) {
	c := newHistoryClient(t)
	c.h.store = storage.NewRuleStore(storage.NewStorage(filepath.Join(t.TempDir(), "rules.json")))
	for _, host := range []string{"a.test", "b.test"} {
		if err := c.h.store.Add(host, "127.0.0.1:8090"); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Add(-time.Minute)
	for _, domain := range []string{"a.test", "retired.test"} {
		c.h.history.RecordVisit(history.Visit{IP: "192.0.2.123", Domain: domain, Known: true, At: now, Method: "GET", Path: "/wp-content/plugins/private-plugin/file", Status: 403, Outcome: "blocked"})
	}
	read := func() (map[string]history.SiteActivity, time.Time) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://panel.test/diagnostics/map", nil)
		req.Header.Set("Accept", "application/json")
		req.AddCookie(c.cookie)
		w := httptest.NewRecorder()
		c.h.DiagnosticsMap(w, req)
		var data struct {
			Activity   map[string]history.SiteActivity
			ActivityAt time.Time
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.ActivityAt.IsZero() {
			t.Fatal(w.Code, w.Body)
		}
		for _, raw := range []string{"192.0.2.123", "private-plugin", "retired.test", "wp-content"} {
			if strings.Contains(w.Body.String(), raw) {
				t.Fatalf("unexpected %q in site summary", raw)
			}
		}
		return data.Activity, data.ActivityAt
	}
	rows, at := read()
	a := rows["a.test"]
	if len(rows) != 2 || rows["b.test"].Count != 0 || a.Count != 1 || a.Blocked != 1 || len(a.Signals) != 1 || a.Signals[0].Kind != "wp-plugins" {
		t.Fatal(rows)
	}
	if _, cached := read(); !cached.Equal(at) {
		t.Fatal("expected same snapshot")
	}
	if err := c.h.store.Remove("a.test"); err != nil {
		t.Fatal(err)
	}
	if next, _ := read(); len(next) != 1 || next["a.test"].Count != 0 {
		t.Fatal("stale site in cache", next)
	}
}

func TestMapLiveServiceChecks(t *testing.T) {
	now := time.Now().UTC()
	rule := &storage.Rule{HealthCheckedAt: now, ServiceHTML: []inventory.Check{{ID: "markup.sample"}}}
	const origin = "http://127.0.0.1:8080"
	checks := serviceChecks(rule, origin, now)
	if len(checks) != 1 || checks[0].Scope != origin || rule.ServiceHTML[0].Scope != "" {
		t.Fatal(checks)
	}
	if len(serviceChecks(rule, "", now)) != 0 || len(serviceChecks(rule, origin, now.Add(61*time.Second))) != 0 {
		t.Fatal("invalid origin or stale response")
	}
	rule.HealthError = "service offline"
	if len(serviceChecks(rule, origin, now)) != 0 {
		t.Fatal("failed health check reused")
	}
}
