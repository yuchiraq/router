package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"router/internal/diagnostics"
	"router/internal/history"
	"router/internal/storage"
)

func TestDiagnosticsMapRestoresDomainAddressesAfterRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	open := func() *history.Store {
		t.Helper()
		db, err := history.Open(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	prior := &Handler{diagnostics: NewDiagnostics()}
	prior.SetHistory(open())
	finished := time.Now().UTC().Add(-time.Hour)
	prior.diagnostics.onReport(&diagnostics.Report{Host: "api.example.co.uk", FinishedAt: finished, Addresses: []string{"192.0.2.1", "2001:db8::1"}, TestedAddresses: []string{"192.0.2.1"}})
	prior.diagnostics.onReport(&diagnostics.Report{Host: "live.test", FinishedAt: finished, Addresses: []string{"192.0.2.2"}})
	if err := prior.history.Close(); err != nil {
		t.Fatal(err)
	}

	h := secureTestHandler(t)
	h.store = storage.NewRuleStore(storage.NewStorage(filepath.Join(t.TempDir(), "rules.json")))
	h.diagnostics = NewDiagnostics()
	h.diagnostics.jobs = []diagnosticJob{{State: "done", StartedAt: finished.Add(time.Minute), Report: &diagnostics.Report{
		Host: "live.test", Addresses: []string{"192.0.2.3"}, Web: []diagnostics.Web{{IP: "192.0.2.3", Certificate: &diagnostics.Certificate{Valid: true}}},
	}}}
	h.SetHistory(open())
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	read := func() []mapHistory {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://panel.test/diagnostics/map", nil)
		req.Header.Set("Accept", "application/json")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.DiagnosticsMap(w, req)
		var data struct {
			Jobs        []mapHistory
			DomainRoots map[string]string
			AddressBook map[string]addressDetails
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		if len(data.Jobs) == 0 || data.Jobs[0].Report.Host != "live.test" || len(data.Jobs[0].Report.Web) != 1 || data.AddressBook["192.0.2.3"].Kind == "" || data.AddressBook["192.0.2.2"].Kind != "" {
			t.Fatalf("live certificate or address changed: %+v", data)
		}
		if len(data.Jobs) > 1 && (data.DomainRoots["api.example.co.uk"] != "example.co.uk" || data.AddressBook["2001:db8::1"].Kind == "") {
			t.Fatalf("missing domain root or address: %+v", data)
		}
		return data.Jobs
	}
	jobs := read()
	if len(jobs) != 2 {
		t.Fatalf("jobs %+v", jobs)
	}
	row := jobs[1]
	if row.State != "done" || !row.FinishedAt.Equal(finished) || !row.StartedAt.IsZero() || row.Report.Host != "api.example.co.uk" || !slices.Equal(row.Report.Addresses, []string{"192.0.2.1", "2001:db8::1"}) || row.Report.Web == nil || len(row.Report.Web) != 0 {
		t.Fatalf("restored row %+v", row)
	}
	if err := h.history.Close(); err != nil {
		t.Fatal(err)
	}
	if jobs := read(); len(jobs) != 1 {
		t.Fatalf("closed database fallback: %+v", jobs)
	}
}
