package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/diagnostics"
	"router/internal/inventory"
	"router/internal/storage"
)

func TestInventoryOnlyRefreshesWithReview(t *testing.T) {
	h := secureTestHandler(t)
	h.diagnostics = NewDiagnostics()
	runs := 0
	h.reviews = &reviewMonitor{
		collect: func(time.Time) []reviewRow { return nil },
		collectHost: func(now time.Time) *inventory.HostInventory {
			runs++
			return &inventory.HostInventory{At: now, Version: 1, OS: "Test OS", Addresses: []string{"192.0.2.3"}}
		},
	}
	if got := h.reviews.localHost(time.Now()); got != nil || runs != 0 {
		t.Fatal("Host appeared before the first review")
	}
	if !h.reviews.run(false) {
		t.Fatal("Review did not run")
	}
	for range 3 {
		snapshot := h.diagnosticSnapshot()
		host, ok := snapshot["host"].(*inventory.HostInventory)
		if !ok || host == nil || host.OS != "Test OS" || runs != 1 {
			t.Fatal("Expected a cached host from a single review")
		}
		if _, ok := snapshot["addressBook"].(map[string]addressDetails)["192.0.2.3"]; !ok {
			t.Fatal("Missing interface enrichment")
		}
	}
	if h.reviews.localHost(time.Now().Add(31*time.Minute)) != nil || h.reviews.localHost(time.Now().Add(-2*time.Minute)) != nil {
		t.Fatal("Unreliable timeline accepted")
	}
	if !h.reviews.run(true) || runs != 2 || h.reviews.run(true) || runs != 2 {
		t.Fatal("Manual review must refresh the host and respect the cooldown")
	}
	raw, err := json.Marshal(h.reviews.snapshot())
	if err != nil || strings.Contains(string(raw), "192.0.2.3") || strings.Contains(string(raw), "Test OS") {
		t.Fatal("The review payload should not include the local host")
	}
}

func TestInventoryAddressPrivacy(t *testing.T) {
	h := secureTestHandler(t)
	h.ipStore = storage.NewIPReputationStore(filepath.Join(t.TempDir(), "history.json"))
	h.ipStore.MarkSuspicious("192.0.2.5", "private event")
	h.ipStore.MarkSuspicious("192.0.2.6", "unrelated event")
	h.ipStore.Ban("192.0.2.8")
	h.diagnostics = NewDiagnostics()
	h.diagnostics.jobs = []diagnosticJob{{State: "done", Report: &diagnostics.Report{Addresses: []string{"::ffff:192.0.2.5", "10.0.0.1"}, Ports: []diagnostics.Port{{IP: "192.0.2.8", Number: 80}}}}}
	got := h.diagnosticSnapshot()["addressBook"].(map[string]addressDetails)
	if len(got) != 3 || got["192.0.2.5"].Match == nil || got["192.0.2.5"].Match.Hits != 1 || got["10.0.0.1"].Kind != "local" || got["192.0.2.8"].Match == nil || !got["192.0.2.8"].Match.Banned || got["192.0.2.8"].Match.Hits != 0 {
		t.Fatal(got)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "event") || strings.Contains(string(raw), "192.0.2.6") {
		t.Fatal(string(raw), err)
	}
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	call := func(method, origin, body string, auth bool) int {
		r := httptest.NewRequest(method, "https://panel.test/diagnostics/addresses", strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if auth {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.DiagnosticAddresses(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Header())
		}
		return w.Code
	}
	const body = `["192.0.2.5","2001:db8::1"]`
	const origin = "https://panel.test"
	for _, tc := range []struct {
		verb, origin, body string
		auth               bool
		want               int
	}{
		{"POST", origin, body, true, 200}, {"POST", origin, body, false, 401}, {"POST", "https://other.invalid", body, true, 403},
		{"POST", origin, `["example.test"]`, true, 400}, {"GET", origin, body, true, 405}, {"POST", origin, "[]", true, 400},
		{"POST", origin, body + body, true, 400}, {"POST", origin, `[` + strings.Repeat(`"::1",`, 500) + `"::1"]`, true, 400},
	} {
		if n := call(tc.verb, tc.origin, tc.body, tc.auth); n != tc.want {
			t.Errorf("%s %s => %d, want %d", tc.verb, tc.origin, n, tc.want)
		}
	}
}
