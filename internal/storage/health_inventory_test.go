package storage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHTMLChecksReuseServiceResponse(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "secret=secret-value")
		w.Header().Set("Content-Security-Policy", "script-src 'nonce-secret'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if hits.Add(1) > 1 {
			w.WriteHeader(302)
		}
	}))
	defer upstream.Close()
	store := NewRuleStore(NewStorage(filepath.Join(t.TempDir(), "rules.json")))
	if err := store.Add("demo.test", upstream.URL); err != nil {
		t.Fatal(err)
	}
	store.CheckServices(context.Background())
	first := store.All()[0]
	b, err := json.Marshal(first.ServiceHTML)
	if err != nil || len(first.ServiceHTML) != 10 || strings.Contains(string(b), "secret") || strings.Contains(string(b), "hsts") {
		t.Fatal(string(b), err)
	}
	store.CheckServices(context.Background())
	if hits.Load() != 2 || len(store.All()[0].ServiceHTML) != 0 || len(first.ServiceHTML) != 10 {
		t.Fatal("stale, extra requests or mutated snapshot")
	}
}
