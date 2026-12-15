package panel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/diagnostics"
	"router/internal/storage"
)

func TestDiagnosticsMapOrigins(t *testing.T) {
	for input, want := range map[string]string{
		"EXAMPLE.test.:8099/private?token=private":      "http://example.test:8099",
		"https://Example.TEST/private?password=private": "https://example.test:443",
		"http://example.test":                           "http://example.test:80",
		"https://[2001:db8::1]:08443/private":           "https://[2001:db8::1]:8443",
		"https://[::ffff:192.0.2.10]/":                  "https://192.0.2.10:443",
		"https://Пример.РФ/":                            "https://xn--e1afmkfd.xn--p1ai:443",
		"http://example.test:0":                         "",
		"https://example.test:65536":                    "",
		"http://example.test:private":                   "",
		"https://private:password@example.test":         "",
		"http://[fe80::1%25private]/":                   "",
		"file:///private":                               "",
		"http://example.test/#private":                  "",
	} {
		if got := serviceOrigin(input); got != want {
			t.Errorf("serviceOrigin(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestMapTransportAndHistory(t *testing.T) {
	for service, level := range map[string]string{
		"http://localhost:80": "ok", "http://127.0.0.1:8080": "ok", "http://[::1]:8099": "ok",
		"http://internal.test:8088": "medium", "http://192.0.2.1:8099": "medium",
		"https://internal.test:8443": "ok", "": "unknown",
	} {
		if review := transportReview(service); review.Level != level || review.Evidence == "" || review.Verify == "" {
			t.Fatal(review)
		}
	}
	d := NewDiagnostics()
	report := &diagnostics.Report{Host: "demo.test", Addresses: []string{"192.0.2.4"},
		Web: []diagnostics.Web{{URL: "https://demo.test/", IP: "192.0.2.4", Certificate: &diagnostics.Certificate{Valid: true}, Redirect: "private-path",
			Headers: map[string]string{"Server": "private-header"}}}, Ports: []diagnostics.Port{{Number: 8443, Service: "private-service"}}}
	d.jobs = []diagnosticJob{{State: "failed", Report: report}, {State: "running"}, {State: "done", Report: report}}
	result := d.mapHistory()
	raw, err := json.Marshal(result)
	if err != nil || len(result) != 1 || len(result[0].Report.Web) != 1 || strings.Contains(string(raw), "private-") {
		t.Fatal(string(raw), err)
	}
}

func TestDiagnosticsMapAccessAndRoutes(t *testing.T) {
	h := secureTestHandler(t)
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	call := func(method string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.test/diagnostics/map", nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Origin", "https://panel.test")
		if auth {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.DiagnosticsMap(w, r)
		return w
	}
	if w := call("GET", false); w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
	if w := call("POST", true); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
		t.Fatal(w.Code, w.Header())
	}
	if w := call("GET", true); w.Code != http.StatusServiceUnavailable {
		t.Fatal(w.Code)
	}
	h.store = storage.NewRuleStore(storage.NewStorage(filepath.Join(t.TempDir(), "rules.json")))
	h.store.SetPanelAddress("127.0.0.1:8162")
	if w := call("GET", true); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"routes":[]`) {
		t.Fatal(w.Code, w.Body.String())
	}

	const down = "https://upstream.test/private-path?token=private-token"
	for host, target := range map[string]string{
		"down.test":                 down,
		"Panel.TEST.:9443":          "127.0.0.1:8162",
		"paused.test":               "localhost:8080",
		"site.test":                 "https://upstream.test:8443/private-path?key=private-data",
		"invalid.test":              "https://private-user:private-password@upstream.test",
		"invalid.test/private-path": "private-upstream.test:9999",
	} {
		if err := h.store.Add(host, target); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.store.SetRuleMaintenance("paused.test", true); err != nil {
		t.Fatal(err)
	}
	h.store.ReportServiceFailure("down.test", down)
	// Inject an already-observed private request locally, without dialing.
	req := httptest.NewRequest("GET", "https://site.test/private-path?private-query", nil)
	req.TLS.ServerName = "site.test"
	req.RemoteAddr = "198.51.100.3:12345"
	req.Header.Set("Cookie", "user=private-cookie")
	req.Header.Set("Authorization", "Bearer private-auth")
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.8"), Port: 443}
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, addr))
	observed := time.Now().UTC().Add(-time.Minute)
	for _, rule := range h.store.All() {
		if rule.Host == "site.test" {
			rule.Traffic.Observe(req, &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {"secret=private-cookie"}}}, observed)
		}
	}

	read := func() map[string]mapRoute {
		t.Helper()
		w := call("GET", true)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
			t.Fatal(w.Code, w.Header())
		}
		for _, secret := range []string{"private-", "198.51.100.3", ":9443", cookie.Value} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("map leaked %q", secret)
			}
		}
		var result struct {
			CheckedAt time.Time  `json:"checkedAt"`
			Routes    []mapRoute `json:"routes"`
			Skipped   int        `json:"skipped"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.CheckedAt.IsZero() || len(result.Routes) != 5 || result.Skipped != 1 {
			t.Fatal(err, w.Body.String())
		}
		routes := make(map[string]mapRoute)
		for _, row := range result.Routes {
			routes[row.Host] = row
		}
		return routes
	}
	rows := read()
	if r := rows["panel.test"]; !r.Panel || r.State != "pending" || r.Service != "http://127.0.0.1:8162" {
		t.Fatal(r)
	}
	if r := rows["down.test"]; r.State != "down" || r.HealthAt.IsZero() || r.Service != "https://upstream.test:443" {
		t.Fatal(r)
	}
	if r := rows["paused.test"]; r.State != "paused" || r.Panel {
		t.Fatal(r)
	}
	if r := rows["invalid.test"]; r.Host == "" || r.Service != "" {
		t.Fatal(r)
	}
	site := rows["site.test"]
	if site.State != "pending" || site.Service != "https://upstream.test:8443" || len(site.Observations) != 1 {
		t.Fatal(site)
	}
	if obs := site.Observations[0]; obs.IP != "192.0.2.8" || !obs.SeenAt.Equal(observed) || !obs.CheckedAt.IsZero() || len(obs.Checks) != 0 {
		t.Fatal(obs)
	}
	if err := h.store.SetMaintenanceMode(true); err != nil {
		t.Fatal(err)
	}
	rows = read()
	if rows["down.test"].State != "paused" || rows["site.test"].State != "paused" || rows["panel.test"].State != "pending" {
		t.Fatal(rows)
	}
	for _, rule := range h.store.All() {
		if rule.Host == "site.test" && !rule.LastAccess.IsZero() {
			t.Fatal("read changed route access time")
		}
	}
	h.invalidateSession(cookie.Value)
	if w := call("GET", true); w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
}
