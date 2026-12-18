package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"router/internal/history"
)

func (c historyClient) visits(t *testing.T, method, query string, status int) history.VisitPageData {
	t.Helper()
	r := httptest.NewRequest(method, "https://panel.test/diagnostics/visits?"+query, nil)
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Origin", "https://panel.test")
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	w := httptest.NewRecorder()
	c.h.DiagnosticsVisits(w, r)
	raw := w.Body.String()
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(raw, "private-test") {
		t.Fatalf("unexpected %s response: %d %v %s", method, w.Code, w.Header(), raw)
	}
	if status == 405 && w.Header().Get("Allow") != "GET" {
		t.Fatal("missing allowed method", w.Header())
	}
	var page history.VisitPageData
	if status == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if page.Domains == nil || page.Visits == nil || page.Signals == nil || page.Bans == nil || page.Missed != 0 || page.Limit != history.VisitPage {
			t.Fatalf("incomplete visits response: %+v", page)
		}
	}
	return page
}

func TestDiagnosticsVisitsFilteredSignals(t *testing.T) {
	c := newHistoryClient(t)
	const ip = "192.0.2.10"
	now := time.Now().UTC().Add(-time.Minute)
	for _, domain := range []string{"a.test", "b.test"} {
		c.h.history.RecordVisit(history.Visit{IP: ip, Domain: domain, Known: true, At: now, Method: "GET", Path: "/wp-content/plugins/private-test/file", Status: 403, Outcome: "blocked"})
	}
	page := c.visits(t, "GET", "ip="+ip+"&filter=blocked&known=1&domain=a.test&offset=30", 200)
	if len(page.Visits) != 0 || page.Total != 1 || len(page.Signals) != 1 ||
		page.Signals[0] != (history.VisitSignal{Kind: "wp-plugins", Count: 1, ClientErrors: 1, Blocked: 1, Last: now}) {
		t.Fatalf("wrong filtered signals: %+v", page)
	}
}

func TestDiagnosticsVisitsAccessAndValidation(t *testing.T) {
	c := newHistoryClient(t)
	const q = "ip=192.0.2.7"
	for _, cookie := range []*http.Cookie{nil, {Name: "router_session", Value: "invalid"}} {
		guest := historyClient{h: c.h, cookie: cookie}
		guest.visits(t, "GET", q, 401)
		guest.visits(t, "POST", q, 401)
	}
	c.visits(t, "POST", q, 405)
	c.visits(t, "DELETE", q, 405)
	for _, query := range []string{"", "ip=site.example.org", "ip=192.0.2.0%2F24", "ip=%3A%3A", "ip=fe80%3A%3A1%25zone",
		q + "&known=2", q + "&days=0", q + "&days=91", q + "&days=all", q + "&offset=-1", q + "&offset=1000000000",
		q + "&offset=bad", q + "&domain=private-test.example%2Fpath", q + "&filter=private-test"} {
		c.visits(t, "GET", query, 400)
	}
	if got := c.visits(t, "GET", q, 200); got.Total != 0 || got.Days != history.Days || got.IP != "192.0.2.7" {
		t.Fatal(got)
	}
	if err := c.h.history.Close(); err != nil {
		t.Fatal(err)
	}
	c.visits(t, "GET", q, 503)
	c.h.SetHistory(nil)
	c.visits(t, "GET", q, 503)
}

func TestDiagnosticsVisitsSeparatesIncomingTrafficFromDNS(t *testing.T) {
	c := newHistoryClient(t)
	const ip, host = "2001:db8::4", "store.example.org"
	const q = "ip=2001%3Adb8%3A%3A4&days=7"
	now := time.Now().UTC().Add(-time.Minute)
	c.h.history.RecordVisit(history.Visit{IP: ip, Domain: host, Known: true, At: now, Method: "GET", Path: "/api/private-test?private-test", Status: 200, Outcome: "served"})
	c.h.history.RecordVisit(history.Visit{IP: ip, Domain: "unknown.example", At: now.Add(time.Second), Method: "GET", Path: "/", Status: 404, Outcome: "unknown"})
	c.h.history.RecordVisit(history.Visit{IP: ip, Domain: host, Known: true, At: now.Add(-8 * 24 * time.Hour), Method: "HEAD", Path: "/", Status: 403, Outcome: "blocked"})
	c.h.history.RecordVisit(history.Visit{IP: ip + "0", Domain: host, Known: true, At: now, Method: "GET", Path: "/private-test", Status: 200, Outcome: "served"})
	c.h.ipStore.Ban(ip)

	page := c.visits(t, "GET", q+"&domain=Store.example.org%3A443&known=1", 200)
	if page.IP != ip || page.Days != 7 || page.Total != 1 || len(page.Visits) != 1 || page.Visits[0].Path != "/api/~" ||
		page.Visits[0].Status != 200 || page.Visits[0].Domain != host || !page.Visits[0].Known ||
		len(page.Bans) != 1 || page.Bans[0].Kind != "manual" || len(page.Domains) != 2 {
		t.Fatalf("bad IP detail: %+v", page)
	}
	unknown := c.visits(t, "GET", q+"&known=0&filter=suspicious", 200)
	if len(unknown.Visits) != 1 || unknown.Visits[0].Domain != "unknown.example" || unknown.Visits[0].Known ||
		!unknown.Visits[0].BanAt.IsZero() {
		t.Fatal("untrusted Host or manual ban mislabeled", unknown)
	}
	if got := c.visits(t, "GET", q+"&filter=trigger", 200); got.Total != 0 || len(got.Bans) != 1 {
		t.Fatal("invented manual trigger", got)
	}
	if got := c.visits(t, "GET", q+"&offset=1", 200); got.Total != 2 || len(got.Visits) != 1 || got.Visits[0].IP != ip || got.Visits[0].Domain != host {
		t.Fatal("wrong offset or IP", got)
	}
	snapshot := c.read(t)
	traffic := snapshot.Traffic[ip]
	if snapshot.TrafficUnavailable || snapshot.Dropped != 0 || traffic == nil || traffic.Count != 3 || traffic.Suspicious != 1 || traffic.Blocked != 1 ||
		len(traffic.Targets) != 1 || traffic.Targets[0] != host || len(snapshot.Roots) != 0 || len(snapshot.Events) != 1 || snapshot.Events[0].Domain != "" {
		t.Fatalf("traffic leaked into DNS or lost domain associations: %+v", snapshot)
	}
}
