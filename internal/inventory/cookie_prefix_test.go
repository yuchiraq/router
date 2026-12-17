package inventory

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestCookiePrefixes(t *testing.T) {
	for _, tc := range []struct {
		header, level string
	}{
		{"ordinary=__Host-private", "info"},
		{"__other-private=v", "info"},
		{"unrelated-malformed", "info"},
		{"__Secure-private=v; Domain=private.example; Secure", "ok"},
		{"__Secure-private=v; HttpOnly", "low"},
		{"__Host-private=v; Path=/; Secure", "ok"},
		{"__hOST-private=v; pAtH = /; sECuRe", "ok"},
		{"__Host-private=v; Path=/", "low"},
		{"__Host-private=v; Secure", "low"},
		{"__Host-private=v; Secure; Path=/private", "low"},
		{"__Host-private=v; Secure; Path=/; DOMAIN=private.example", "low"},
		{"__Host-private=; Max-Age=0; Path=/", "low"},
		{"__Http-private=v; Secure; HttpOnly", "ok"},
		{"__Http-private=v; Secure", "low"},
		{"__Host-Http-private=v; Secure; HttpOnly; Path=/", "ok"},
		{"__Host-Http-private=v; Secure; HttpOnly; Path=/; Domain=private.example", "low"},
		{"__Host-Http-private=v; Secure; Path=/", "low"},
		{"__Host-private=v; Secure; Path=/; Domain=", "unknown"},
		{"__Host-private=v; Secure; Path=/; path=/private", "unknown"},
		{"__Host-private=v; Secure; Path=relative", "unknown"},
		{"__Host-private=v; Secure=false; Path=/", "unknown"},
		{"__Host-private=v; Secure; Path=/" + strings.Repeat("x", 1024), "unknown"},
		{"__Host-private; Secure; Path=/", "unknown"},
		{"__Host-private=" + strings.Repeat("x", 4096), "unknown"},
	} {
		got := reviewCookiePrefixes(http.Header{"Set-Cookie": {tc.header}})
		if got.ID != "cookie.prefix" || got.Level != tc.level || got.Evidence == "" || got.Verify == "" ||
			(got.Level == "low" && got.Fix == "") {
			t.Errorf("%q gives %+v, want %s", tc.header, got, tc.level)
		}
	}
	if got := reviewCookiePrefixes(nil); got.Level != "info" || got.Fix != "" {
		t.Fatal(got)
	}
}

func TestCookiePrefixSummary(t *testing.T) {
	h := http.Header{"Set-Cookie": {
		"__Secure-private-good=private-value; Secure",
		"__Host-Http-private-bad=private-value; Path=/private-path; Domain=private.example",
		"__Host-private-error",
		"ordinary=private-value",
	}}
	before := h.Clone()
	got := reviewCookiePrefixes(h)
	if !reflect.DeepEqual(h, before) || got.Level != "low" {
		t.Fatal(got)
	}
	for _, want := range []string{"Проверено 2", "Без Secure — 1", "Path=/ — 1", "Domain — 1", "HttpOnly — 1", "Неоднозначных заголовков — 1"} {
		if !strings.Contains(got.Evidence, want) {
			t.Errorf("missing %q in %q", want, got.Evidence)
		}
	}
	encoded, err := json.Marshal(got)
	if err != nil || strings.Contains(string(encoded), "private") {
		t.Fatal("cookie data in summary or serialization error")
	}
}
