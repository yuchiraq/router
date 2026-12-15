package inventory

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func incoming(ip string) *http.Request {
	r := httptest.NewRequest("GET", "https://shop.example.test/", nil)
	r.TLS.ServerName = "shop.example.test"
	r.Header.Set("X-Forwarded-For", "192.0.2.21")
	r.RemoteAddr = "192.0.2.22:8000"
	addr := &net.TCPAddr{IP: net.ParseIP(ip), Port: 443}
	return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
}

func TestOnlyLocalSocketAndSanitizedChecks(t *testing.T) {
	var traffic Traffic
	now := time.Now()
	r := incoming("2001:db8::3")
	res := &http.Response{StatusCode: 200, Header: http.Header{}}
	res.Header.Set("Set-Cookie", "token=private-value")
	res.Header.Set("Content-Security-Policy", "script-src 'nonce-private-value'")
	res.Header.Set("Content-Type", "text/html; charset=utf-8")
	r.TLS.ServerName = "other.test"
	traffic.Observe(r, res, now)
	traffic.Observe(httptest.NewRequest("GET", "http://shop.example.test/", nil), res, now)
	if len(traffic.Snapshot(now)) != 0 {
		t.Fatal("unmatched SNI or cleartext recorded")
	}
	r.TLS.ServerName = r.Host
	r.URL.RawQuery = "private-value"
	traffic.Observe(r, res, now)
	r.URL.RawQuery = ""
	r.Header.Set("Cookie", "private-value")
	traffic.Observe(r, res, now)
	r.Header.Del("Cookie")
	r.Header.Set("Authorization", "private-value")
	traffic.Observe(r, res, now)
	r.Header.Del("Authorization")
	res.StatusCode = 302
	traffic.Observe(r, res, now)
	res.StatusCode = 200
	res.Header.Set("Content-Type", "application/json")
	traffic.Observe(r, res, now)
	obs := traffic.Snapshot(now)
	if len(obs) != 1 || obs[0].IP != "2001:db8::3" || len(obs[0].Checks) != 0 {
		t.Fatal(obs)
	}
	res.Header.Set("Content-Type", "text/html; charset=utf-8")
	traffic.Observe(r, res, now)
	traffic.Observe(r, res, now.Add(time.Second))
	obs = traffic.Snapshot(now)
	if len(obs[0].Checks) == 0 || !obs[0].CheckedAt.Equal(now) {
		t.Fatal(obs)
	}
	raw, _ := json.Marshal(obs)
	if strings.Contains(string(raw), "private-value") || strings.Contains(string(raw), "192.0.2.") {
		t.Fatal(string(raw))
	}
	obs[0].Checks[0].ID = "modified"
	if traffic.Snapshot(now)[0].Checks[0].ID == "modified" {
		t.Fatal("mutable snapshot")
	}
	r.URL.Path = "/not-home"
	traffic.Observe(r, res, now.Add(time.Hour))
	if obs = traffic.Snapshot(now.Add(retention)); len(obs) != 1 || len(obs[0].Checks) > 0 {
		t.Fatal("stale checks", obs)
	}
	if len(traffic.Snapshot(now.Add(retention+time.Hour))) != 0 {
		t.Fatal("expired address")
	}
}

func TestTrafficBounded(t *testing.T) {
	var traffic Traffic
	var wg sync.WaitGroup
	now := time.Now()
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"} {
		wg.Go(func() {
			r := incoming(ip)
			for i := range 50 {
				traffic.Observe(r, &http.Response{StatusCode: 204}, now.Add(time.Duration(i)*time.Second))
				traffic.Snapshot(now)
			}
		})
	}
	wg.Wait()
	if n := len(traffic.Snapshot(now)); n != 4 {
		t.Fatal(n)
	}
}
