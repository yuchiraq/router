package panel

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPasswordAccessToggle(t *testing.T) {
	h := secureTestHandler(t)
	h.templates = map[string]*template.Template{"login": template.Must(template.ParseFiles("static/login.html"))}
	passkeys, err := NewPasskeys("https://panel.test")
	if err != nil {
		t.Fatal(err)
	}
	h.SetPasskeys(passkeys)
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	other := h.createSession()
	request := func(path string, body url.Values, session *http.Cookie, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://panel.test"+path, strings.NewReader(body.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		if path == "/login" {
			h.Login(w, r)
		} else {
			h.SavePasswordAccess(w, r)
		}
		return w
	}
	form := url.Values{"enabled": {"true"}, "password": {"test-password-123"}}
	if w := request("/account/password-access", form, nil, "https://panel.test"); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request("/account/password-access", form, cookie, "https://evil.test"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	form.Set("password", "wrong")
	if w := request("/account/password-access", form, cookie, "https://panel.test"); w.Code != 401 || h.adminStore.PublicPasswordLogin() {
		t.Fatal(w.Code)
	}
	form.Set("password", "test-password-123")
	if w := request("/account/password-access", form, cookie, "https://panel.test"); w.Code != 200 || !h.adminStore.PublicPasswordLogin() {
		t.Fatal(w.Code, w.Body.String())
	}
	login := url.Values{"username": {"admin"}, "password": {"test-password-123"}}
	if w := request("/login", login, nil, "https://panel.test"); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	form.Set("enabled", "false")
	if w := request("/account/password-access", form, cookie, "https://panel.test"); w.Code != 409 {
		t.Fatal("public lockout allowed", w.Code)
	}
	// Local recovery can disable password access without a registered public key.
	r := httptest.NewRequest("POST", "http://localhost:8162/account/password-access", strings.NewReader(form.Encode()))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://localhost:8162")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.SavePasswordAccess(w, r)
	if w.Code != 200 || h.adminStore.PublicPasswordLogin() {
		t.Fatal(w.Code)
	}
	if w := request("/login", login, nil, "https://panel.test"); w.Code != 403 {
		t.Fatal("public login not disabled", w.Code)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "router_session", Value: other})
	if h.isAuthenticated(r) {
		t.Fatal("other session not revoked")
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(cookie)
	if !h.isAuthenticated(r) {
		t.Fatal("current session revoked")
	}
}
