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
	if err != nil || len(first.ServiceHTML) != 11 || strings.Contains(string(b), "secret") || strings.Contains(string(b), "hsts") ||
		first.ServiceHTML[10].ID != "markup.sample" || first.ServiceHTML[10].Level != "unknown" {
		t.Fatal(string(b), err)
	}
	store.CheckServices(context.Background())
	if hits.Load() != 2 || len(store.All()[0].ServiceHTML) != 0 || len(first.ServiceHTML) != 11 {
		t.Fatal("stale, extra requests or mutated snapshot")
	}
}

func TestMarkupUsesOnlySuccessfulRootSample(t *testing.T) {
	const form = `<form><input type=password name=private-name value=private-value></form>`
	for _, tc := range []struct {
		name, path, media, body string
		status                  int
		coverage                string
		finding                 bool
	}{
		{"html", "/", "text/html; charset=UTF-8", form, 200, "info", true},
		{"limit", "", "text/html", "<p>" + strings.Repeat("x", 4096) + form, 200, "info", false},
		{"charset", "", "text/html; charset=utf-16", form, 200, "unknown", false},
		{"truncated", "", "text/html", form, 200, "unknown", false},
		{"path", "/page", "text/html", form, 200, "", false},
		{"query", "/?key=value", "text/html", form, 200, "", false},
		{"binary", "/", "application/octet-stream", form, 200, "", false},
		{"redirect", "/", "text/html", form, 302, "", false},
		{"denied", "/", "text/html", form, 403, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", tc.media)
				if tc.name == "truncated" {
					w.Header().Set("Content-Length", "2000")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			rule := &Rule{Host: "demo.test", Target: server.URL + tc.path}
			if err := probeService(context.Background(), rule); err != nil || hits.Load() != 1 {
				t.Fatal("health request changed", err, hits.Load())
			}
			var coverage string
			var finding bool
			for _, c := range rule.ServiceHTML {
				if c.ID == "markup.sample" {
					coverage = c.Level
				}
				if c.ID == "markup.password-get" {
					finding = true
				}
			}
			if coverage != tc.coverage || finding != tc.finding || (tc.coverage == "" && len(rule.ServiceHTML) != 0) {
				t.Fatalf("coverage=%q, password observation=%v", coverage, finding)
			}
			b, err := json.Marshal(rule.ServiceHTML)
			if err != nil || strings.Contains(string(b), "private-") {
				t.Fatal("markup leaked into service snapshot")
			}
		})
	}
}
