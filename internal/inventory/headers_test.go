package inventory

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestReviewHTML(t *testing.T) {
	headers := http.Header{
		"Strict-Transport-Security": {`includeSubDomains; MAX-age = "31536000"; preload`},
		"Content-Security-Policy":   {"default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"},
		"X-Content-Type-Options":    {" NoSniff "},
		"Referrer-Policy":           {"unsafe-url", "strict-origin-when-cross-origin, unknown"},
		"Set-Cookie":                {"__Secure-private-name=private-value; Secure; HttpOnly; SameSite=Lax"},
	}
	before := headers.Clone()
	good, empty := ReviewHTML(headers), ReviewHTML(nil)
	ids := []string{"hsts", "nosniff", "csp", "framing", "referrer", "cookies", "csp.base", "csp.forms", "csp.objects", "cors", "cookie.prefix"}
	if len(good) != len(ids) || len(empty) != len(ids) || !reflect.DeepEqual(before, headers) {
		t.Fatal("inconsistent result count or input was changed")
	}
	for i, id := range ids {
		a, b := good[i], empty[i]
		want := "ok"
		if id == "cors" {
			want = "info"
		}
		if a.ID != id || b.ID != id || a.Scope != "" || a.Level != want || b.Level == "ok" ||
			a.Title == "" || a.Evidence == "" || a.Verify == "" || b.Evidence == "" || (b.Fix == "" && id != "cookies" && id != "cookie.prefix" && id != "cors") {
			t.Fatal(a, b)
		}
	}
}

func TestHeaderSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, input, id, want string
	}{
		{"Strict-Transport-Security", "max-age=0", "hsts", "low"},
		{"Strict-Transport-Security", "max-age=60", "hsts", "info"},
		{"Strict-Transport-Security", "max-age=-1", "hsts", "low"},
		{"Strict-Transport-Security", "max-age=31536000; MAX-AGE=0", "hsts", "low"},
		{"Strict-Transport-Security", "includeSubDomains", "hsts", "low"},
		{"Strict-Transport-Security", "max-age=31536000; includeSubDomains=false", "hsts", "low"},
		{"Strict-Transport-Security", "max-age=31536000; extension=value", "hsts", "unknown"},
		{"X-Content-Type-Options", "nosniff, other", "nosniff", "ok"},
		{"X-Content-Type-Options", "other, nosniff", "nosniff", "low"},
		{"Referrer-Policy", "no-referrer, unsafe-url, unsupported", "referrer", "low"},
		{"Referrer-Policy", "same-origin", "referrer", "ok"},
		{"Referrer-Policy", "origin", "referrer", "info"},
		{"X-Frame-Options", "SAMEORIGIN", "framing", "ok"},
		{"X-Frame-Options", "ALLOW-FROM https://example.test", "framing", "low"},
		{"Content-Security-Policy-Report-Only", "script-src 'none'", "csp", "medium"},
		{"Content-Security-Policy-Report-Only", "frame-ancestors 'none'", "framing", "low"},
		{"Content-Security-Policy", "DEFAULT-SRC 'none'; script-src 'unsafe-inline'", "csp", "medium"},
		{"Content-Security-Policy", "default-src *; script-src 'self'; script-src *", "csp", "ok"},
		{"Content-Security-Policy", "script-src 'unsafe-eval' 'self'", "csp", "medium"},
		{"Content-Security-Policy", "script-src 'unsafe-inline' 'nonce-abc' https: 'strict-dynamic'", "csp", "unknown"},
		{"Content-Security-Policy", "script-src 'unsafe-inline' 'sha256-abc'", "csp", "unknown"},
		{"Content-Security-Policy", "default-src 'self'; script-src-elem *", "csp", "unknown"},
		{"Content-Security-Policy", "script-src *, script-src 'self'", "csp", "ok"},
		{"Content-Security-Policy", "script-src *, script-src 'unsafe-inline'", "csp", "unknown"},
		{"Content-Security-Policy", "default-src 'none'", "framing", "low"},
		{"Content-Security-Policy", "frame-ancestors 'none' *", "framing", "low"},
		{"Content-Security-Policy", "frame-ancestors https://embed.example.test", "framing", "unknown"},
		{"Set-Cookie", "a=v; Secure; SameSite=Lax", "cookies", "info"},
		{"Set-Cookie", "a=v; Secure; HttpOnly; SameSite=bogus", "cookies", "info"},
		{"Set-Cookie", "a=v; Secure; HttpOnly; SameSite=None", "cookies", "ok"},
		{"Set-Cookie", "a=v; SameSite=None", "cookies", "medium"},
		{"Set-Cookie", "a=v; HttpOnly; SameSite=Strict", "cookies", "low"},
		{"Set-Cookie", "a=v; Max-Age=0", "cookies", "unknown"},
		{"Set-Cookie", "invalid", "cookies", "unknown"},
	} {
		h := http.Header{}
		h.Set(tc.name, tc.input)
		for _, check := range ReviewHTML(h) {
			if check.ID == tc.id && check.Level != tc.want {
				t.Errorf("%s %q gives %s, expected %s", tc.name, tc.input, check.Level, tc.want)
			}
		}
	}
}

func TestReviewHTMLRedactionAndCombinedHeaders(t *testing.T) {
	h := http.Header{
		"Strict-Transport-Security": {"max-age=31536000", "max-age=0"},
		"Content-Security-Policy":   {"script-src 'nonce-private-value'", "frame-ancestors *"},
		"X-Frame-Options":           {"DENY"},
		"Set-Cookie":                {"private-name=private-value; Secure; HttpOnly; SameSite=Lax", "private-name-2=private-value; SameSite=None", "bad-private-value"},
		"X-Powered-By":              {"private-value"},
	}
	checks := ReviewHTML(h)
	data, err := json.Marshal(checks)
	if err != nil || strings.Contains(string(data), "private-") {
		t.Fatal("could not safely serialize checks")
	}
	want := []string{"low", "low", "unknown", "low", "info", "medium", "info", "info", "info", "info", "info"}
	for i, check := range checks {
		if check.Level != want[i] {
			t.Errorf("%s level %s, expected %s", check.ID, check.Level, want[i])
		}
	}
	if !strings.Contains(checks[5].Evidence, "Проверено 2") || !strings.Contains(checks[5].Evidence, "Без Secure — 1") {
		t.Error("cookie aggregation", checks[5])
	}
	h.Set("Content-Security-Policy", strings.Repeat("x", 64<<10))
	for _, check := range ReviewHTML(h) {
		if check.Level != "unknown" || len(check.Evidence) > 256 {
			t.Error("oversized header not handled", check.ID)
		}
	}
}
