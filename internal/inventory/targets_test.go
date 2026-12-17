package inventory

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestCSPDestinations(t *testing.T) {
	for _, tc := range []struct{ policy, base, forms, objects string }{
		{"", "info", "info", "info"},
		{"default-src 'self'", "info", "info", "ok"},
		{"default-src *; object-src 'none'; form-action 'self'; BASE-URI 'none'", "ok", "ok", "ok"},
		{"object-src https:; form-action *; base-uri http://*", "low", "low", "low"},
		{"form-action 'none'; form-action *; base-uri *; base-uri 'self'", "low", "ok", "info"},
		{"base-uri *; default-src *, base-uri 'self'; default-src 'none'", "ok", "info", "ok"},
		{"form-action https://private.test; base-uri; object-src; default-src 'self'", "unknown", "unknown", "unknown"},
		{"form-action *, form-action https://private.test", "info", "unknown", "info"},
	} {
		h := http.Header{"Content-Security-Policy-Report-Only": {"base-uri 'none'; form-action 'self'; object-src 'none'"}}
		if tc.policy != "" {
			h.Set("Content-Security-Policy", tc.policy)
		}
		want := map[string]string{"csp.base": tc.base, "csp.forms": tc.forms, "csp.objects": tc.objects}
		for _, c := range ReviewHTML(h) {
			if level, ok := want[c.ID]; ok {
				if c.Level != level {
					t.Errorf("%q %s: got %s want %s", tc.policy, c.ID, c.Level, level)
				}
				delete(want, c.ID)
			}
			checkRedacted(t, c)
		}
		if len(want) > 0 {
			t.Fatal("missing", want)
		}
	}
}

func checkRedacted(t *testing.T, c Check) {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil || strings.Contains(string(data), "private.test") {
		t.Fatal("raw origin in review", c.ID)
	}
}

func TestObservedCORS(t *testing.T) {
	for _, tc := range []struct{ origin, credentials, level string }{
		{"", "", "info"}, {"*", "", "info"}, {"*", "true", "low"}, {"*", "TRUE", "low"},
		{"null", "", "low"}, {"null", " true ", "medium"}, {"https://private.test", "true", "info"},
		{"https://private.test, https://other.test", "", "low"}, {"https://private.test", "false", "low"},
	} {
		h := make(http.Header)
		if tc.origin != "" {
			h.Set("Access-Control-Allow-Origin", tc.origin)
		}
		if tc.credentials != "" {
			h.Set("Access-Control-Allow-Credentials", tc.credentials)
		}
		c := reviewCORS(h)
		checkRedacted(t, c)
		if c.Level != tc.level {
			t.Errorf("%+v %s", tc, c.Level)
		}
	}
	h := http.Header{"Access-Control-Allow-Origin": {"*", "https://private.test"}}
	if reviewCORS(h).Level != "low" {
		t.Fatal("repeated origin")
	}
	for _, name := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"} {
		h.Set(name, strings.Repeat("x", 65536))
		for _, c := range ReviewHTML(h) {
			if c.Level != "unknown" {
				t.Fatal("missing budget check", name, c.ID)
			}
		}
		h.Del(name)
	}
}
