package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTargetAndSSRFGuards(t *testing.T) {
	for _, raw := range []string{"localhost", "127.0.0.1", "127.1", "http://10.0.0.1/", "https://[::1]", "http://[::ffff:127.0.0.1]", "http://169.254.169.254", "http://168.63.129.16", "100.100.100.200", "0.0.0.0", "224.0.0.1", "192.0.2.1", "https://example.com@127.0.0.1", "https://example.com/path", "https://example.com?q=1", "file:///etc/passwd", "ftp://example.com", "1.1.1.1/24", "2130706433", "https://[fe80::1%25eth0]", "https://example.com:70000", "https://bad_label.example.com", ""} {
		t.Run(raw, func(t *testing.T) {
			parsed, err := parseTarget(raw)
			if err != nil {
				return
			}
			// Non-canonical numeric DNS names must still be rejected after resolution.
			if raw != "127.1" {
				t.Fatalf("accepted %s: %+v", raw, parsed)
			}
			_, err = resolve(context.Background(), parsed.host, func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			})
			if err == nil {
				t.Fatal("accepted private resolution")
			}
		})
	}
	for _, raw := range []string{"93.85.231.126", "example.by", "https://example.by/", "https://example.by:8443", "[2606:4700:4700::1111]"} {
		if _, err := parseTarget(raw); err != nil {
			t.Fatal(raw, err)
		}
	}
	if _, err := resolve(context.Background(), "example.by", func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.2")}, nil
	}); err == nil {
		t.Fatal("mixed DNS answers accepted")
	}
	if _, err := resolve(context.Background(), "example.by", func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("failure") }); err == nil {
		t.Fatal("lookup failure ignored")
	}
}

func TestPortValidation(t *testing.T) {
	for _, raw := range []string{"0", "65536", "22-80", "22;whoami", "80,", strings.Repeat("1,", 200)} {
		if _, err := ParsePorts(raw); err == nil {
			t.Fatal(raw)
		}
	}
	var tooMany []string
	for i := 1; i < 34; i++ {
		tooMany = append(tooMany, strconv.Itoa(i))
	}
	if _, err := ParsePorts(strings.Join(tooMany, ",")); err == nil {
		t.Fatal("port limit ignored")
	}
	ports, err := ParsePorts("443,22,22")
	if err != nil || len(ports) != 2 || ports[0] != 22 {
		t.Fatal(ports, err)
	}
	if Validate(Options{Target: "example.by", CheckWeb: true}) == nil {
		t.Fatal("authorization confirmation not required")
	}
	if Validate(Options{Target: "example.by", Authorized: true}) == nil {
		t.Fatal("no checks selected")
	}
}

func TestPinnedHTTPRedirectsAndRedaction(t *testing.T) {
	redirected := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected = true }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "target.example.test:") {
			t.Error(r.Host)
		}
		w.Header().Set("Location", other.URL+"/?secret=hidden")
		w.Header().Set("Set-Cookie", "session=do-not-record; Path=/")
		w.Header().Set("X-Secret", "do-not-record")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(302)
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	result := checkWeb(context.Background(), target{host: "target.example.test"}, netip.MustParseAddr("127.0.0.1"), "http", port)
	if result.Status != 302 || redirected || result.Error != "" {
		t.Fatal(result, redirected)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "do-not-record") || strings.Contains(result.Redirect, "secret") {
		t.Fatal(string(encoded))
	}
}

func TestPortsAndTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	rows := scanPorts(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []int{port})
	if len(rows) != 1 || rows[0].State != "open" {
		t.Fatal(rows)
	}
	if portState(syscall.ECONNREFUSED) != "closed" || portState(context.DeadlineExceeded) != "timeout" {
		t.Fatal("port classification")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rows := scanPorts(ctx, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []int{port, port, port}); len(rows) > 3 {
		t.Fatal(rows)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS must not send HTTP") }))
	defer server.Close()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cert := inspectTLS(ctx, "not-the-cert.example", server.Listener.Addr().String())
	if cert.Valid || cert.Error == "" || cert.NotAfter.IsZero() {
		t.Fatal(cert)
	}
}

func TestHeaderFindings(t *testing.T) {
	h := http.Header{"Strict-Transport-Security": []string{"max-age=31536000"}, "Content-Security-Policy": []string{"default-src 'self'; frame-ancestors 'none'"}, "X-Content-Type-Options": []string{"nosniff"}, "Referrer-Policy": []string{"same-origin"}}
	if findings := headerFindings(h, "https"); len(findings) != 1 || findings[0].Level != "ok" {
		t.Fatal(findings)
	}
	h.Set("Strict-Transport-Security", "max-age=0")
	if findings := headerFindings(h, "https"); len(findings) != 1 || findings[0].Level != "warning" {
		t.Fatal(findings)
	}
}
