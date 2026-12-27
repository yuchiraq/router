package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/diagnostics"
)

func TestProtectionAccess(t *testing.T) {
	c := newHistoryClient(t)
	for _, test := range []struct {
		method string
		auth   bool
		code   int
	}{
		{"GET", false, 401}, {"POST", true, 405}, {"GET", true, 200},
	} {
		r := httptest.NewRequest(test.method, "https://panel.test/diagnostics/protection", nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Origin", "https://panel.test")
		r.Header.Set("X-Router-Request", "1")
		if test.auth {
			r.AddCookie(c.cookie)
		}
		w := httptest.NewRecorder()
		c.h.DiagnosticsProtection(w, r)
		if w.Code != test.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%+v: %d", test, w.Code)
		}
		if w.Code == http.StatusOK && !json.Valid(w.Body.Bytes()) {
			t.Fatal("expected JSON")
		}
	}
}

func TestProtectionView(t *testing.T) {
	h := newHistoryClient(t).h
	path := filepath.Join(t.TempDir(), "status.json")
	const ip = "192.0.2.1"
	h.ipStore.Ban(ip)
	h.ipStore.MarkSuspicious("192.0.2.2", "test")
	now := time.Now().UTC()
	stamp := now.Format(time.RFC3339)
	snapshot := `{"takenAt":"` + stamp + `","tools":[{"package":"ufw","version":"1","state":"active","log":"private"}],
    "ssh":{"active":5,"total":10,"complete":true,"maxretry":5,"bans":[
    {"ip":"::ffff:192.0.2.1","since":"` + stamp + `","until":"` + now.Add(time.Hour).Format(time.RFC3339) + `"},
    {"ip":"2001:db8::4"},{"ip":"invalid"},{"ip":"192.0.2.3","until":"` + stamp + `"},{"ip":"fe80::1%eth0"}]}}`
	if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	job := func(state string, age time.Duration, ports ...diagnostics.Port) diagnosticJob {
		return diagnosticJob{State: state, Report: &diagnostics.Report{Host: ip, FinishedAt: now.Add(-age), Ports: ports}}
	}
	open := diagnostics.Port{IP: ip, Number: 80, State: "open"}
	h.diagnostics.jobs = []diagnosticJob{
		job("cancelled", 0, open), job("failed", 0, open),
		job("done", time.Minute, diagnostics.Port{IP: ip, Number: 80, State: "closed"},
			diagnostics.Port{IP: "192.0.2.2", Number: 80, State: "open"}, diagnostics.Port{IP: ip, Number: 22, State: "open"}),
		job("done", time.Hour, open, diagnostics.Port{IP: ip, Number: 443, State: "open"}),
	}
	v := h.protectionView(path, now)
	if v.Source != "ok" || len(v.Tools) != 1 || v.SSH == nil || v.SSH.Complete || len(v.Bans) != 2 {
		t.Fatalf("bad snapshot: %+v", v)
	}
	b := v.Bans[0]
	if b.IP != ip || b.Web == nil || b.Web.Auto || b.SSH == nil || !b.SSH.Until.After(now) ||
		len(b.Ports) != 2 || b.Ports[80].State != "closed" || b.Ports[443].State != "open" ||
		v.Bans[1].Web != nil || v.Bans[1].SSH == nil || len(v.Bans[1].Ports) > 0 {
		t.Fatalf("incorrect join: %+v", b)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "192.0.2.3") {
		t.Fatal("unexpected data in response")
	}
	for _, age := range []time.Duration{5 * time.Minute, -2 * time.Minute} {
		v = h.protectionView(path, now.Add(age))
		if v.Source == "ok" || v.SSH != nil || len(v.Tools) != 0 || len(v.Bans) != 1 || v.Bans[0].SSH != nil || v.Bans[0].Web == nil {
			t.Fatalf("untrusted snapshot: %+v", v)
		}
	}
	for _, data := range []string{"{", "{}", strings.Repeat("x", 4<<20+1)} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if v = h.protectionView(path, now); v.Source != "unavailable" || len(v.Bans) != 1 {
			t.Fatal("bad snapshot should not hide web bans")
		}
	}
}
