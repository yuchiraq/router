package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"router/internal/history"
	"router/internal/linehistory"
	"strings"
	"testing"
	"time"
)

const ooklaExample = `{"type":"result","ping":{"latency":6.2,"jitter":0.11},"download":{"bandwidth":62500000,"bytes":1010000},"upload":{"bandwidth":31250000,"bytes":720000},"packetLoss":0,"server":{"id":27486,"country":"Belarus","ip":"203.0.113.1"},"interface":{"externalIp":"203.0.113.3"},"isp":"private ISP","result":{"persisted":true,"url":"https://www.speedtest.net/result/c/12345678-9999-7777-1111-123456789012"}}`

func TestOoklaResult(t *testing.T) {
	r, err := parseOokla([]byte(ooklaExample), 27486)
	if err != nil || r.Download != 500 || r.Upload != 250 || r.Ping != 6.2 || r.Jitter != 0.11 || r.Received != 1010000 || r.Sent != 720000 || r.Loss == nil || *r.Loss != 0 || r.ResultURL == "" {
		t.Fatal(r, err)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "private ISP") || strings.Contains(string(raw), "203.0.113.") {
		t.Fatal("sensitive values included")
	}
	for _, pair := range [][2]string{{"Belarus", "Poland"}, {"27486", "1999"}, {"\"result\"", "\"log\""}, {"62500000", "null"}, {"31250000", "-1"}, {"720000", "0"}, {"6.2", "null"}, {"Loss\":0", "Loss\":101"}} {
		if _, err := parseOokla([]byte(strings.Replace(ooklaExample, pair[0], pair[1], 1)), 27486); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
	r, err = parseOokla([]byte(strings.NewReplacer("\"packetLoss\":0,", "", "speedtest.net", "speedtest.net.example.com").Replace(ooklaExample)), 27486)
	if err != nil || r.Loss != nil || r.ResultURL != "" {
		t.Fatal(r, err)
	}
}
func TestLineSlots(t *testing.T) {
	for _, test := range []struct{ utc, want string }{
		{"2026-12-28T21:59:00Z", "2026-12-28T21:00:00+03:00"},
		{"2026-12-28T22:00:00Z", "2026-12-29T01:00:00+03:00"},
		{"2026-12-28T18:05:00Z", "2026-12-28T21:00:00+03:00"},
		{"2026-12-28T17:59:00Z", "2026-12-28T17:00:00+03:00"},
	} {
		at, _ := time.Parse(time.RFC3339, test.utc)
		if got := speedSlot(at).Format(time.RFC3339); got != test.want {
			t.Fatal(test.utc, got)
		}
	}
}

func newSpeedHistory(t *testing.T) *linehistory.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "history")
	db, err := history.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := linehistory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}
func TestLineSettingsAndReports(t *testing.T) {
	store := newSpeedHistory(t)
	h := secureTestHandler(t)
	run := func(context.Context) (speedResult, error) { return parseOokla([]byte(ooklaExample), 27486) }
	s := &SpeedTest{state: "idle", history: store, servers: []speedServer{
		{ID: "ookla-27486", Name: "Минск · A1", Provider: "Speedtest", run: run},
		{ID: "librespeed", Name: "Внешний", ManualOnly: true, run: run},
	}}
	t.Cleanup(s.Wait)
	h.SetSpeedTest(s)
	token := h.createSession()
	request := func(method, path, body string, auth bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "https://panel.test/stats/speedtest"+path, strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Origin", "https://panel.test")
		if auth {
			r.AddCookie(&http.Cookie{Name: "router_session", Value: token})
		}
		w := httptest.NewRecorder()
		if path == "" {
			h.SpeedTest(w, r)
		} else {
			h.SpeedHistory(w, r)
		}
		if w.Code != want {
			t.Fatalf("%s %s: %d / %d %s", method, path, w.Code, want, w.Body)
		}
		if want < 300 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cache header missing")
		}
		if strings.Contains(path, "format=csv") && want == 200 && !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
			t.Fatal("CSV headers")
		}
		return w.Body.String()
	}
	request("GET", "/history", "", false, 401)
	request("PUT", "", "{}", false, 401)
	request("PUT", "/history", "", true, 405)
	for _, args := range []string{"days=-1", "days=0", "days=366", "days=a", "format=x"} {
		request("GET", "/history?"+args, "", true, 400)
	}
	for _, body := range []string{`{"server":"ookla-27486","host":"https://example.com"}`, `{"server":"--help"}`, `{"server":"ookla-27486"}{}`, "null", strings.Repeat("x", 4500)} {
		request("POST", "", body, true, 400)
	}
	const cfg = `{"server":"ookla-27486","automatic":true,"tariffDown":500,"tariffUp":250,"isp":"Белтелеком"}`
	request("PUT", "", strings.Replace(cfg, "ookla-27486", "librespeed", 1), true, 400)
	request("PUT", "", strings.Replace(cfg, "500", "-1", 1), true, 400)
	request("PUT", "", cfg, true, 200)
	slot := speedSlot(time.Now())
	if err := s.launch("", slot, false); err != nil {
		t.Fatal(err)
	}
	result := awaitSpeedState(t, s, "done")
	if result.NextAt.IsZero() || result.Last.Mode != "auto" || result.Last.TariffDown != 500 || result.Last.ResultURL == "" || result.Last.ISP != "Белтелеком" {
		t.Fatal(result)
	}
	s.mu.Lock()
	s.next = time.Time{}
	s.mu.Unlock()
	if err := s.launch("", slot, false); !errors.Is(err, linehistory.ErrDuplicate) {
		t.Fatal(err)
	}
	request("POST", "", `{"server":"librespeed"}`, true, 202)
	if v := awaitSpeedState(t, s, "done"); v.Settings.Server != "ookla-27486" || v.Last.Mode != "manual" || v.Last.ServerID != "librespeed" {
		t.Fatal(v)
	}
	var data linehistory.Report
	if err := json.Unmarshal([]byte(request("GET", "/history?days=1&server=ookla-27486", "", true, 200)), &data); err != nil || data.Summary.Done != 1 || data.Summary.AvgUpload != 250 {
		t.Fatal(data, err)
	}
	request("GET", "/history?mode=bad", "", true, 400)
	csv := request("GET", "/history?format=csv&days=7&mode=auto", "", true, 200)
	if !strings.Contains(csv, "Белтелеком") || !strings.Contains(csv, "500,000") || !strings.Contains(csv, "Минск · A1") || strings.Contains(csv, "librespeed") {
		t.Fatal(csv)
	}
	request("PUT", "", strings.Replace(cfg, "true", "false", 1), true, 200)
	if err := s.launch("", slot.Add(4*time.Hour), false); !errors.Is(err, errSpeedUnavailable) {
		t.Fatal(err)
	}
	t.Setenv("ROUTER_OOKLA_BIN", filepath.Join(t.TempDir(), "speedtest"))
	t.Setenv("ROUTER_OOKLA_ACCEPTED", "1")
	t.Setenv("ROUTER_SPEED_AUTO", "1")
	t.Setenv("ROUTER_PANEL_ONLY", "1")
	restored := StartLineMonitor(t.Context(), store).status()
	if restored.Last == nil || restored.Last.ServerID != "librespeed" || restored.Settings.TariffDown != 500 || restored.Settings.Automatic {
		t.Fatal(restored)
	}
}

func TestLineConsentAndSeed(t *testing.T) {
	t.Setenv("ROUTER_SPEEDTEST_BIN", "")
	t.Setenv("ROUTER_OOKLA_BIN", filepath.Join(t.TempDir(), "speedtest"))
	t.Setenv("ROUTER_OOKLA_ACCEPTED", "")
	t.Setenv("ROUTER_PANEL_ONLY", "1")
	store := newSpeedHistory(t)
	if status := StartLineMonitor(t.Context(), store).status(); status.State != "disabled" || len(status.Servers) > 0 {
		t.Fatal(status)
	}
	t.Setenv("ROUTER_OOKLA_ACCEPTED", "1")
	t.Setenv("ROUTER_SPEED_AUTO", "1")
	t.Setenv("ROUTER_SPEED_DEFAULT", "ookla-27486")
	t.Setenv("ROUTER_SPEED_ISP", "Белтелеком")
	t.Setenv("ROUTER_SPEED_DOWN", "500")
	t.Setenv("ROUTER_SPEED_UP", "250")
	StartLineMonitor(t.Context(), store)
	if cfg, err := store.Settings(); err != nil || !cfg.Automatic || cfg.Server != "ookla-27486" || cfg.TariffDown != 500 || cfg.TariffUp != 250 || cfg.ISP != "Белтелеком" {
		t.Fatal(cfg, err)
	}
}
