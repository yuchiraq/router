package proxy

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"router/internal/stats"
	"router/internal/storage"
)

func TestMapObservesOnlyAlreadyForwardedResponses(t *testing.T) {
	var count atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Set-Cookie", "private-cookie=private-value; Secure; HttpOnly; SameSite=Lax")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Write([]byte("private-body"))
	}))
	defer upstream.Close()

	file := filepath.Join(t.TempDir(), "rules.json")
	s := storage.NewRuleStore(storage.NewStorage(file))
	if err := s.Add("site.test", upstream.URL); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{store: s, stats: stats.New()}
	r := httptest.NewRequest("GET", "https://site.test/", nil)
	r.TLS.ServerName = "site.test"
	r.Header.Set("X-Forwarded-For", "192.0.2.9")
	r.RemoteAddr = "192.0.2.10:3045"
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("192.0.2.80"), Port: 443}))
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "private-body" || !strings.Contains(w.Header().Get("Set-Cookie"), "private-value") {
		t.Fatal("observer changed the response")
	}
	for range 3 {
		obs := s.All()[0].Traffic.Snapshot(time.Now())
		if len(obs) != 1 || obs[0].IP != "192.0.2.80" || len(obs[0].Checks) != 11 {
			t.Fatal(obs)
		}
		data, err := json.Marshal(obs)
		if err != nil || strings.Contains(string(data), "private-") || strings.Contains(string(data), "192.0.2.9") || strings.Contains(string(data), "192.0.2.10") {
			t.Fatal("private fields in map", err)
		}
	}
	if count.Load() != 1 {
		t.Fatal("unexpected extra request")
	}
	if err := s.SetMaintenanceMode(true); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(saved), "192.0.2.80") || strings.Contains(string(saved), "Traffic") {
		t.Fatal("observations persisted", err)
	}
	previous := s.All()[0]
	if err := s.Add("site.test", upstream.URL+"/new"); err != nil {
		t.Fatal(err)
	}
	previous.Traffic.Observe(r, w.Result(), time.Now())
	if len(s.All()[0].Traffic.Snapshot(time.Now())) != 0 {
		t.Fatal("old traffic carried over to a replacement route")
	}
	reloaded := storage.NewRuleStore(storage.NewStorage(file))
	if reloaded.All()[0].Traffic == nil {
		t.Fatal("no observer on loaded rule")
	}
}
