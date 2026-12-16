package history

import (
	"strings"
	"testing"
)

func TestVisitHost(t *testing.T) {
	for raw, want := range map[string]string{
		"Site.Example.ORG.:443": "site.example.org",
		"ПРИМЕР.РФ":             "xn--e1afmkfd.xn--p1ai",
		"localhost:8080":        "localhost",
		"192.0.2.1:80":          "192.0.2.1",
		"[2001:0db8::1]:443":    "2001:db8::1",
		"2001:0db8::1":          "2001:db8::1",
		"[::ffff:192.0.2.1]":    "192.0.2.1",
	} {
		got := CanonicalHost(raw)
		if got != want || CanonicalHost(got) != got {
			t.Errorf("%q => %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{"", " ", "bad host", "example.org\n", "user:pass@site.test", "foo..org", "foo..",
		"site.test/secret", "site.test?key=private", "site.test#secret", "site.test:0", "site.test:65536", "site.test:", "site.test:token",
		"[fe80::a%zone]", "[example.org]", "[example.org]:443", "*.example.org", "-foo.org", "example.org-",
		strings.Repeat("x", 64) + ".org", strings.Repeat("abcd.", 51) + "org"} {
		if got := CanonicalHost(raw); got != "" {
			t.Errorf("accepted invalid authority %q as %q", raw, got)
		}
	}
}

func TestVisitMethod(t *testing.T) {
	for _, s := range []string{"GET", "HEAD", "OPTIONS", "POST", "PROPFIND", "LOCK", "UNLOCK", "MKCOL", "COPY", "MOVE", "PATCH", "DELETE"} {
		if CleanMethod(s) != s {
			t.Errorf("lost %q", s)
		}
	}
	for _, s := range []string{"", "GET\nPOST", "private-method", "get", strings.Repeat("A", 4000)} {
		if CleanMethod(s) != "OTHER" {
			t.Errorf("unexpected method accepted")
		}
	}
}

func TestVisitPath(t *testing.T) {
	for raw, want := range map[string]string{
		"/": "/", "*": "*", "": "/~", "https://example.org/customer": "/~",
		"/login?redirect=/admin#/test":     "/login",
		"/wp-admin/":                       "/wp-admin/",
		"/.ENV.production":                 "/.env.production",
		"/.env.veryprivate":                "/.env.~",
		"/.git/config":                     "/.git/config",
		"/wp-login.php":                    "/wp-login.php",
		"/index.php;sessionid=abc123/data": "/index.php",
		"/etc/passwd":                      "/etc/passwd",
		"/phpmyadmin/index.php":            "/phpmyadmin/index.php",
		"/adminer.php":                     "/adminer.php",
		"/diagnostics/visits?ip=192.0.2.1": "/diagnostics/visits",
		"/passkeys/login/finish":           "/passkeys/login/finish",
		"/_router/maintenance/status":      "/_router/maintenance/status",
		"/site/qr/login":                   "/site/qr/login",
		"/ru/business-design":              "/ru/business-design",
		"/api/contact":                     "/api/contact",
		"/services/water_lowering":         "/services/water_lowering",
		"/objects/edit/42":                 "/objects/edit/~",
		"/object/aa-bb/documents/2024/pdf": "/object/~/documents/~/pdf",
		"/gallery/image/Фото-Иван.jpg":     "/gallery/image/~.jpg",
		"/profile/keys/ef3ac7f2-4c62-4499-a1f0-56a37c222235/delete": "/profile/keys/~/delete",
		"/s/login/file/file":                    "/s/~/file/~",
		"/cloud/archive/admin":                  "/cloud/archive/~",
		"/users/admin":                          "/users/~",
		"/dav/private/contacts/user.pdf":        "/dav/~/~/~.pdf",
		"/token/login/password/secret":          "/token/~",
		"/reset/123456":                         "/reset/~",
		"/telegram/webhook/123456:SECRET":       "/telegram/webhook/~",
		"/.well-known/acme-challenge/sensitive": "/.well-known/acme-challenge/~",
		"/api/v1/users/alice@example.org":       "/api/v1/users/~",
		"/api/v1/users/alice#key=private":       "/api/v1/users/~",
		"/api/v1/private%3Fkey%3Dsensitive/123": "/api/v1/~/~",
		"/login\r\nAAAA":                        "/login",
		"/user/9876543210":                      "/user/~",
		"/static/a\x00b.svg":                    "/static/~.svg",
		"/static/" + strings.Repeat("x", 1024):  "/static/~",
		strings.Repeat("/api", 100):             strings.Repeat("/api", 8) + "/~",
	} {
		got := CleanPath(raw)
		if got != want || CleanPath(got) != got {
			t.Errorf("%q => %q => %q, want %q", raw, got, CleanPath(got), want)
		}
	}
}

func FuzzVisitProjection(f *testing.F) {
	for _, s := range []string{"/", "/ABC.json", "/.env.secret?anything", "//../\\\t/hidden\x00secret", "[2001:db8::1]:80", "ПРИМЕР.РФ", "/s/site/keys/12345", "GET"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		path, host, method := CleanPath(raw), CanonicalHost(raw), CleanMethod(raw)
		if CleanPath(path) != path || CleanMethod(method) != method || CanonicalHost(host) != host {
			t.Fatalf("unstable projection %q %q %q", path, method, host)
		}
		if len(path) > 256 || len(method) > 16 || len(host) > 253 {
			t.Fatal("excessive length")
		}
		for _, c := range path + host + method {
			if c < '!' || c > '~' || strings.ContainsRune("?#@%<>=&", c) {
				t.Fatal("unsafe text")
			}
		}
	})
}
