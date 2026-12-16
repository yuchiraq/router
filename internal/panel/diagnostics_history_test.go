package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"router/internal/diagnostics"
	"router/internal/history"
	"router/internal/inventory"
	"router/internal/reputation"
	"router/internal/storage"
)

type historyClient struct {
	h      *Handler
	cookie *http.Cookie
}

func newHistoryClient(t *testing.T) historyClient {
	t.Helper()
	h := secureTestHandler(t)
	dir := t.TempDir()
	db, err := history.Open(filepath.Join(dir, "history"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	h.ipStore = storage.NewIPReputationStoreWithSink(filepath.Join(dir, "ips.json"), db.Ban)
	h.diagnostics = NewDiagnostics()
	h.SetHistory(db)
	return historyClient{h: h, cookie: &http.Cookie{Name: "router_session", Value: h.createSession()}}
}

func (c historyClient) request(t *testing.T, method, body string, status int, headers ...http.Header) string {
	t.Helper()
	r := httptest.NewRequest(method, "https://panel.test/diagnostics/history", strings.NewReader(body))
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Origin", "https://panel.test")
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	for _, overrides := range headers {
		for key, values := range overrides {
			r.Header.Set(key, values[0])
		}
	}
	w := httptest.NewRecorder()
	c.h.DiagnosticsHistory(w, r)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: expected %d and no-store, got %d %v %s", method, status, w.Code, w.Header(), w.Body)
	}
	return w.Body.String()
}

type historyResult struct {
	Now                time.Time
	Current            map[string]currentIP
	Networks           map[string]inventory.IPInfo
	Events             []history.Event
	Roots              map[string]string
	Unavailable        bool
	Days, Limit        int
	Traffic            map[string]*history.Traffic
	TrafficDays        int
	TrafficUnavailable bool
	Sources            []reputation.Source
	Listings           map[string][]reputation.Hit
	Dropped            uint64
	Missed             uint64
}

func (c historyClient) read(t *testing.T) historyResult {
	t.Helper()
	raw := c.request(t, "GET", "", 200)
	if strings.Contains(raw, "private-test") {
		t.Fatal("returned private request or report data")
	}
	var got historyResult
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Now.IsZero() || got.Current == nil || got.Networks == nil || got.Roots == nil || got.Events == nil ||
		got.Days != history.Days || got.Limit != history.Limit || got.Missed != 0 {
		t.Fatalf("invalid history response: %s", raw)
	}
	return got
}

func reportJSON(t *testing.T, report historyReport) string {
	t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestDiagnosticsHistoryAccess(t *testing.T) {
	c := newHistoryClient(t)
	body := reportJSON(t, historyReport{Host: "example.org", Addresses: []string{"192.0.2.1"}, Finished: time.Now()})
	for _, cookie := range []*http.Cookie{nil, {Name: "router_session", Value: "invalid"}} {
		unauth := historyClient{h: c.h, cookie: cookie}
		unauth.request(t, "GET", "", 401)
		unauth.request(t, "POST", body, 401)
	}
	c.request(t, "PUT", body, 405)
	c.request(t, "POST", body, 403, http.Header{"Origin": {"https://other.invalid"}})
	c.request(t, "POST", body, 403, http.Header{"Sec-Fetch-Site": {"cross-site"}})
	c.request(t, "POST", body, 403, http.Header{"Origin": {""}})
	c.request(t, "POST", body, 415, http.Header{"Content-Type": {"text/plain"}})
	c.request(t, "POST", body+body, 400)
	c.request(t, "POST", strings.Repeat(" ", 65536)+body, 400)
	if got := c.read(t); got.Unavailable || len(got.Events) != 0 {
		t.Fatalf("unexpected state after rejected requests: %+v", got)
	}
}

func TestDiagnosticsHistoryRejectsInvalidImports(t *testing.T) {
	c := newHistoryClient(t)
	const ip = "192.0.2.8"
	now := time.Now().UTC()
	valid := historyReport{Host: "example.org", Addresses: []string{ip}, Finished: now}
	body := reportJSON(t, valid)
	for _, extra := range []string{
		`"kind":"manual"`, `"banned":true`, `"reason":"private-test"`, `"imported":false`,
		`"ports":[]`, `"web":[]`, `"startedAt":null`, `"events":[{"kind":"auto"}]`,
	} {
		c.request(t, "POST", strings.TrimSuffix(body, "}")+","+extra+"}", 400)
	}
	for _, host := range []string{"", "local", "bad..example.org", "https://example.org/", "example.org:443", "user@example.org", "example.org/query", "192.0.2.9"} {
		r := valid
		r.Host = host
		c.request(t, "POST", reportJSON(t, r), 400)
	}
	for _, bad := range []string{"not-an-address", "fe80::1%test", "0.0.0.0", "::", "::ffff:0.0.0.0", "224.0.0.1", "::ffff:224.0.0.1"} {
		t.Run(bad, func(t *testing.T) {
			r := valid
			r.Addresses = []string{ip, bad}
			c.request(t, "POST", reportJSON(t, r), 400)
		})
	}
	for _, r := range []historyReport{
		{Host: valid.Host, Finished: now},
		{Host: valid.Host, Addresses: valid.Addresses},
		{Host: valid.Host, Addresses: valid.Addresses, Finished: now.Add(time.Hour)},
		{Host: valid.Host, Addresses: valid.Addresses, Finished: now.AddDate(0, 0, -history.Days-1)},
		{Host: valid.Host, Addresses: valid.Addresses, Tested: []string{"192.0.2.10"}, Finished: now},
		{Host: valid.Host, Addresses: valid.Addresses, Tested: []string{ip, ip}, Finished: now},
		{Host: valid.Host, Addresses: slices.Repeat([]string{ip}, 513), Finished: now},
	} {
		c.request(t, "POST", reportJSON(t, r), 400)
	}
	if got := c.read(t); len(got.Events) != 0 || len(got.Current) != 0 || len(got.Networks) != 0 {
		t.Fatalf("invalid payload changed history: %+v", got)
	}
}

func TestDiagnosticsHistoryProjectionAndReplay(t *testing.T) {
	c := newHistoryClient(t)
	const name, ip, v6 = "api.example.co.uk", "192.0.2.4", "2001:db8::1"
	now := time.Now().UTC()
	report := historyReport{
		Host: "API.Example.CO.UK.", Addresses: []string{"::ffff:" + ip, ip, v6, "2001:0db8::01"},
		Tested: []string{"2001:0db8:0:0:0:0:0:1"}, Finished: now.Add(-time.Hour),
	}
	ipOnly := historyReport{Host: "2001:0db8::1", Addresses: []string{v6}, Finished: now}
	for _, tc := range []struct {
		report historyReport
		n      int
	}{{report, 2}, {report, 0}, {ipOnly, 1}, {ipOnly, 0}} {
		raw := c.request(t, "POST", reportJSON(t, tc.report), 200)
		var counts map[string]int
		if err := json.Unmarshal([]byte(raw), &counts); err != nil || len(counts) != 1 || counts["addresses"] != tc.n {
			t.Fatalf("expected %d inserted addresses, got %s (%v)", tc.n, raw, err)
		}
	}
	got := c.read(t)
	want := []history.Event{
		{IP: v6, Kind: "check", At: now, Imported: true},
		{IP: v6, Domain: name, Kind: "check", At: report.Finished, Imported: true},
		{IP: ip, Domain: name, Kind: "dns", At: report.Finished, Imported: true},
	}
	if got.Unavailable || !slices.Equal(got.Events, want) || len(got.Roots) != 1 || got.Roots[name] != "example.co.uk" ||
		len(got.Networks) != 2 || len(got.Current) != 0 {
		t.Fatalf("unexpected domain/IP projection: %+v", got)
	}
}

func TestDiagnosticsHistoryLiveStateAndFallback(t *testing.T) {
	t.Setenv("IP_AUTO_BAN_HITS", "2")
	c := newHistoryClient(t)
	const observed, automatic, manual, removed = "10.0.0.4", "192.0.2.2", "192.0.2.3", "192.0.2.9"
	store := c.h.ipStore
	store.MarkSuspicious(observed, "private-test")
	store.MarkSuspicious(automatic, "private-test")
	store.MarkSuspicious(automatic, "private-test")
	store.Ban(manual)
	store.Ban(removed)
	store.Unban(removed)
	store.Remove(removed)
	got := c.read(t)
	if got.Unavailable || len(got.Events) != 4 || got.Events[0].Kind != "unban" || got.Events[0].IP != removed ||
		got.Events[3].Kind != "auto" || got.Events[3].Reason != "other" || len(got.Networks) != 4 {
		t.Fatalf("invalid timeline: %+v", got)
	}
	auto := got.Current[automatic]
	m := got.Current[manual]
	if len(got.Current) != 3 || !auto.Banned || !auto.Auto || auto.Hits != 2 || auto.First.IsZero() || auto.Last.IsZero() ||
		auto.Since.IsZero() || !auto.Until.After(auto.Since) || !m.Banned || m.Auto || m.Hits != 0 ||
		!m.First.IsZero() || !m.Last.IsZero() || m.Since.IsZero() || !m.Until.IsZero() ||
		got.Current[observed].Hits != 1 || got.Current[observed].Banned || got.Networks[observed].Kind != "local" {
		t.Fatalf("invalid live state: %+v", got.Current)
	}
	if err := c.h.history.Close(); err != nil {
		t.Fatal(err)
	}
	body := reportJSON(t, historyReport{Host: "example.org", Addresses: []string{observed}, Finished: time.Now()})
	for _, db := range []*history.Store{c.h.history, nil} {
		c.h.SetHistory(db)
		if db == nil && c.h.diagnostics.onReport != nil {
			t.Fatal("disabled history still has a report callback")
		}
		if got := c.read(t); !got.Unavailable || len(got.Events) != 0 || len(got.Networks) != 3 ||
			len(got.Current) != 3 || got.Current[automatic] != auto || got.Networks[observed].Kind != "local" {
			t.Fatalf("live state unavailable without history: %+v", got)
		}
		c.request(t, "POST", body, 503)
	}
}

func TestDiagnosticsHistoryOnlyCompletedJobs(t *testing.T) {
	c := newHistoryClient(t)
	now := time.Now().UTC()
	for _, state := range []string{"failed", "done"} {
		finished := make(chan struct{})
		d := &Diagnostics{run: func(ctx context.Context, _ diagnostics.Options) (*diagnostics.Report, error) {
			context.AfterFunc(ctx, func() { close(finished) })
			report := &diagnostics.Report{
				Host: state + ".example.org", Addresses: []string{"192.0.2.2"}, FinishedAt: now,
				Web: []diagnostics.Web{{URL: "https://example.org/private-test", Headers: map[string]string{"Cookie": "private-test"}}},
			}
			if state == "failed" {
				return report, errors.New("private-test")
			}
			return report, nil
		}}
		c.h.diagnostics = d
		c.h.SetHistory(c.h.history)
		if err := d.start(diagnostics.Options{Target: "example.org", CheckWeb: true, Authorized: true}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Fatal("mock diagnostics did not complete")
		}
		if job := d.snapshot()["jobs"].([]diagnosticJob)[0]; job.State != state {
			t.Fatalf("got state %s, expected %s", job.State, state)
		}
	}
	want := history.Event{IP: "192.0.2.2", Domain: "done.example.org", Kind: "dns", At: now}
	if got := c.read(t); !slices.Equal(got.Events, []history.Event{want}) {
		t.Fatalf("unexpected job history: %+v", got.Events)
	}
}
