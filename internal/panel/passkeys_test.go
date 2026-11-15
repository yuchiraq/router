package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/storage"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestPasskeyOriginAndChallenges(t *testing.T) {
	const origin = "https://pnl.example.test"
	s, err := NewPasskeys(origin)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"http://pnl.example.test", origin + "/", origin + "/path", "https://user@pnl.example.test"} {
		if _, err := NewPasskeys(invalid); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	h := &Handler{passkeys: s, adminStore: storage.NewAdminStore(filepath.Join(t.TempDir(), "admin.json"), "admin", "test-only-password"), auth: newAuthState()}
	call := func(handler http.HandlerFunc, from, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, origin+"/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from)
		r.Header.Set("Accept", "application/json")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	if w := call(h.PasskeyLoginBegin, "https://other.example.test", `{}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call(h.PasskeyRegisterBegin, origin, `{}`); w.Code != 401 {
		t.Fatal(w.Code)
	}
	start := call(h.PasskeyLoginBegin, origin, `{}`)
	var options struct {
		PublicKey struct {
			Challenge, UserVerification string
		}
	}
	if start.Code != 200 || json.Unmarshal(start.Body.Bytes(), &options) != nil || options.PublicKey.Challenge == "" || options.PublicKey.UserVerification != "required" {
		t.Fatal(start.Code, start.Body.String())
	}
	cookie := start.Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != passkeyLogin.path() {
		t.Fatal(cookie)
	}
	if w := call(h.PasskeyLoginFinish, origin, `{}`, cookie); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := call(h.PasskeyLoginFinish, origin, `{}`, cookie); w.Code != 401 || !strings.Contains(w.Body.String(), "заново") {
		t.Fatal(w.Code, w.Body.String())
	}
	adminCookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	if w := call(h.PasskeyRegisterBegin, origin, `{"name":"Test key","password":"bad"}`, adminCookie); w.Code != 401 {
		t.Fatal(w.Code)
	}
	register := call(h.PasskeyRegisterBegin, origin, `{"name":"Test key","password":"test-only-password"}`, adminCookie)
	if register.Code != 200 {
		t.Fatal(register.Code, register.Body.String())
	}
	otherSession := &http.Cookie{Name: "router_session", Value: h.createSession()}
	if w := call(h.PasskeyRegisterFinish, origin, `{}`, otherSession, register.Result().Cookies()[0]); w.Code != 401 || !strings.Contains(w.Body.String(), "заново") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestPasskeyChallengeExpiryAndFlow(t *testing.T) {
	s, err := NewPasskeys("http://localhost:8163")
	if err != nil {
		t.Fatal(err)
	}
	s.pending["expired"] = passkeyChallenge{flow: passkeyLogin, data: webauthn.SessionData{Expires: time.Now().Add(-time.Minute)}}
	s.pending["registration"] = passkeyChallenge{flow: passkeyRegister, data: webauthn.SessionData{Expires: time.Now().Add(time.Minute)}}
	for _, entry := range []string{"expired", "registration"} {
		r := httptest.NewRequest(http.MethodPost, "http://localhost:8163/", nil)
		r.AddCookie(&http.Cookie{Name: string(passkeyLogin), Value: entry})
		if _, ok := s.consume(httptest.NewRecorder(), r, passkeyLogin); ok {
			t.Fatalf("accepted %s", entry)
		}
	}
	if len(s.pending) != 1 || s.pending["registration"].flow != passkeyRegister {
		t.Fatal("login consumed a registration challenge")
	}
}
