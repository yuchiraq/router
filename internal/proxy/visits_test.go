package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"router/internal/history"
	"router/internal/stats"
	"router/internal/storage"
)

func visitProxy(t *testing.T, target string) *Proxy {
	t.Helper()
	dir := t.TempDir()
	rules := storage.NewRuleStore(storage.NewStorage(filepath.Join(dir, "rules.json")))
	for _, name := range []string{"site.test", "api.site.test:443"} {
		if err := rules.Add(name, target); err != nil {
			t.Fatal(err)
		}
	}
	return &Proxy{store: rules, stats: stats.New(), reputation: storage.NewIPReputationStore(filepath.Join(dir, "ips.json")), maintenanceTmpl: template.Must(template.New("m").Parse("maintenance"))}
}

func TestProxyStoresExactBanTriggerAndSocketIdentity(t *testing.T) {
	t.Setenv("IP_AUTO_BAN_HITS", "2")
	t.Setenv("IP_AUTO_BAN_WINDOW_SEC", "61")
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if string(body) != "private-body" || r.URL.Query().Get("id") != "private-key" || r.URL.Path != "/api/private-name" {
			t.Error("original request changed")
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("private-result"))
	}))
	defer upstream.Close()

	const ip = "198.51.100.55"
	dir := t.TempDir()
	p := visitProxy(t, upstream.URL)
	journal, err := history.Open(filepath.Join(dir, "history"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	p.reputation = storage.NewIPReputationStoreWithSink(filepath.Join(dir, "ips.json"), journal.Ban)
	p.SetVisitSink(journal.RecordVisit)
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)

	type step struct {
		method, host, path, cleanPath, outcome string
		status                                 int
		known                                  bool
	}
	steps := []step{
		{"POST", "site.test", "/api/private-name?id=private-key", "/api/~", "served", 201, true},
		{"GET", "Unknown.test", "/token/private-id", "/token/~", "unknown", 404, false},
		{"GET", "api.site.test:443", "/.env?key=private-value", "/.env", "probe", 403, true},
		{"GET", "site.test", "/login", "/login", "blocked", 403, true},
		{"HEAD", "unknown.test", "/", "/", "blocked", 403, false},
	}
	start := time.Now()
	var beforeBlock time.Time
	for i, s := range steps {
		req := httptest.NewRequest(s.method, "https://"+s.host+s.path, strings.NewReader("private-body"))
		req.RemoteAddr = "[::ffff:" + ip + "]:8020"
		req.Header.Set("X-Forwarded-For", "192.0.2.2")
		req.Header.Set("X-Real-IP", "192.0.2.2")
		req.Header.Set("Cookie", "private-cookie")
		req.Header.Set("Authorization", "Bearer private-auth")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != s.status {
			t.Fatalf("step %d: status %d", i, rec.Code)
		}
		if i == 0 {
			if rec.Body.String() != "private-result" {
				t.Fatal("original response changed")
			}
			beforeBlock = p.store.All()[1].LastAccess
		}
	}
	if beforeBlock.IsZero() || beforeBlock != p.store.All()[1].LastAccess || upstreamHits.Load() != 1 {
		t.Fatal("blocked request accessed a route")
	}
	page, err := journal.Visits(t.Context(), history.VisitFilter{IP: ip, Days: 1}, time.Now())
	if err != nil || len(page.Visits) != len(steps) || len(page.Bans) != 1 || page.Missed != 0 {
		t.Fatal(page, err)
	}
	for i, s := range steps {
		v := page.Visits[len(steps)-1-i]
		if v.Status != s.status || v.Outcome != s.outcome || v.Method != s.method || v.IP != ip || v.Path != s.cleanPath || v.Known != s.known || v.Domain != history.CanonicalHost(s.host) || v.At.Before(start) || v.At.After(time.Now()) || v.At.Location() != time.UTC {
			t.Fatalf("step %d: %+v", i, v)
		}
		if i == 2 {
			if v.BanAt != page.Bans[0].At || v.WindowHits != 2 || v.WindowSec != 61 || page.Bans[0].Reason != "suspicious path probe" {
				t.Fatalf("wrong trigger: %+v %+v", v, page.Bans)
			}
		} else if !v.BanAt.IsZero() || v.WindowHits != 0 || v.WindowSec != 0 {
			t.Fatal("unrelated request tagged as ban trigger")
		}
	}
	raw, err := json.Marshal(page)
	if err != nil || bytes.Contains(raw, []byte("private-")) || strings.Contains(logs.String(), "private-") {
		t.Fatal("sensitive content reached journal or logs", err)
	}
	traffic, missed, err := journal.Traffic(t.Context(), start)
	h := traffic[ip]
	if err != nil || missed != 0 || len(traffic) != 1 || h == nil || h.Triggers != 1 || h.Blocked != 2 || h.Suspicious != 2 || len(h.Targets) != 2 {
		t.Fatal(h, err)
	}
	for _, target := range h.Targets {
		if target != "site.test" && target != "api.site.test" {
			t.Fatal("unexpected target", target)
		}
	}
}

func TestVisitRecordsInternalResponsesAndCancellation(t *testing.T) {
	t.Setenv("IP_AUTO_BAN_HITS", "9")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer backend.Close()
	p := visitProxy(t, backend.URL)
	var visits []history.Visit
	p.SetVisitSink(func(v history.Visit) { visits = append(visits, v) })
	run := func(method, path, outcome string, code int) {
		t.Helper()
		req := httptest.NewRequest(method, "http://site.test"+path, nil)
		if outcome == "cancelled" {
			ctx, cancel := context.WithCancel(req.Context())
			cancel()
			req = req.WithContext(ctx)
		}
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if len(visits) != 1 || visits[0].Outcome != outcome || visits[0].Status != code || !visits[0].Known || code != 0 && rec.Code != code {
			t.Fatalf("%s %s => %d %+v", method, path, rec.Code, visits)
		}
		visits = nil
	}
	run("GET", "/", "served", 204)
	run("GET", "/.env", "probe", 204)
	run("GET", "/", "cancelled", 0)
	run("POST", "/_router/maintenance/assets/favicon.svg", "served", 405)
	run("GET", "/_router/maintenance/assets/not-a-file", "served", 404)
	run("HEAD", "/_router/maintenance/status", "served", 200)
	if err := p.store.SetMaintenanceMode(true); err != nil {
		t.Fatal(err)
	}
	run("GET", "/", "maintenance", 503)
	if err := p.store.SetMaintenanceMode(false); err != nil {
		t.Fatal(err)
	}
	if err := p.store.SetRuleMaintenance("site.test", true); err != nil {
		t.Fatal(err)
	}
	run("GET", "/.env", "probe", 503)
	run("POST", "/", "maintenance", 503)
	if err := p.store.Add("site.test", "invalid://site.test"); err != nil {
		t.Fatal(err)
	}
	run("GET", "/", "failed", 500)
	if err := p.store.Add("site.test", backend.URL); err != nil {
		t.Fatal(err)
	}
	backend.Close()
	run("GET", "/", "failed", 503)
}

func TestVisitUnknownHostTriggersBanWithActual404(t *testing.T) {
	t.Setenv("IP_AUTO_BAN_HITS", "1")
	p := visitProxy(t, "invalid://unused")
	var got []history.Visit
	p.SetVisitSink(func(v history.Visit) { got = append(got, v) })
	r := httptest.NewRequest("GET", "http://unknown.test:8000/", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 404 || len(got) != 1 || got[0].Known || got[0].Status != 404 || got[0].Outcome != "unknown" || got[0].BanAt.IsZero() || got[0].Domain != "unknown.test" {
		t.Fatal(w.Code, got)
	}
}

func TestVisitWriterPreservesFlushAndFirstFinalStatus(t *testing.T) {
	var got []history.Visit
	rec := httptest.NewRecorder()
	w := &visitWriter{ResponseWriter: rec, visit: &history.Visit{}, sink: func(v history.Visit) { got = append(got, v) }}
	w.WriteHeader(http.StatusEarlyHints)
	if len(got) != 0 {
		t.Fatal("informational response counted as final")
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("body"))
	if err := http.NewResponseController(w).Flush(); err != nil || !rec.Flushed || len(got) != 1 || got[0].Status != http.StatusAccepted {
		t.Fatal(err, got)
	}
}

func TestVisitWebSocketUpgrade(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		if err = c.WriteMessage(websocket.TextMessage, []byte("ok")); err != nil {
			t.Error(err)
			return
		}
		_, _, _ = c.ReadMessage()
	}))
	defer backend.Close()
	p := visitProxy(t, backend.URL)
	visits := make(chan history.Visit, 2)
	p.SetVisitSink(func(v history.Visit) { visits <- v })
	srv := httptest.NewServer(p)
	defer srv.Close()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	ws, _, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws/logs", http.Header{"Host": {"site.test"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, b, err := ws.ReadMessage()
	if err != nil || string(b) != "ok" {
		t.Fatal(err)
	}
	select {
	case v := <-visits:
		if v.Status != 101 || v.Outcome != "served" || !v.Known || v.Path != "/ws/logs" {
			t.Fatal(v)
		}
	case <-time.After(time.Second):
		t.Fatal("upgrade not captured while connected")
	}
}
