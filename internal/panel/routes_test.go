package panel

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"router/internal/storage"
)

func projectRequest(t *testing.T, path string, params url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://panel.test"+path, strings.NewReader(params.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Router-Request", "1")
	r.Header.Set("Accept", "application/json")
	return r
}

func TestRouteProjectRegistry(t *testing.T) {
	projects := []goProject{{ID: "app", Name: "My Go app", Source: "/srv/app", Binary: "/opt/app"}, {ID: "/etc", Name: "invalid"}}
	for _, tc := range []struct {
		values  []string
		add, ok bool
	}{
		{nil, true, true}, {nil, false, false}, {[]string{""}, false, true}, {[]string{"-"}, false, true},
		{[]string{"app"}, false, true}, {[]string{"app"}, true, true}, {[]string{"APP"}, true, false},
		{[]string{"unknown"}, false, false}, {[]string{"app", "other"}, false, false}, {[]string{"/etc"}, false, false},
		{[]string{"/srv/app"}, true, false}, {[]string{"/opt/app"}, false, false},
	} {
		form := url.Values{}
		if tc.values != nil {
			form["goProject"] = tc.values
		}
		id, ok := routeGoProject(projectRequest(t, "/rule/go-project", form), tc.add, projects)
		if ok != tc.ok || (ok && id != form.Get("goProject")) {
			t.Errorf("%+v => %q, %v", tc, id, ok)
		}
	}
	if _, ok := routeGoProject(projectRequest(t, "/add?goProject=app", nil), true, projects); ok {
		t.Fatal("accepted query")
	}
}

func TestRouteProjectAPI(t *testing.T) {
	h := secureTestHandler(t)
	h.store = storage.NewRuleStore(storage.NewStorage(filepath.Join(t.TempDir(), "rules.json")))
	session := &http.Cookie{Name: "router_session", Value: h.createSession()}
	const path = "/rule/go-project"
	const host = "app.test"
	post := func(endpoint string, params url.Values, status int, auth bool, origin string) {
		t.Helper()
		r := projectRequest(t, endpoint, params)
		if auth {
			r.AddCookie(session)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		if endpoint == "/add" {
			h.AddRule(w, r)
		} else {
			h.RuleGoProject(w, r)
		}
		if w.Code != status {
			t.Errorf("%s status %d, want %d", endpoint, w.Code, status)
		}
		if endpoint == path && w.Header().Get("Cache-Control") != "no-store" {
			t.Error("missing no-store")
		}
	}
	data := url.Values{"host": {host}, "goProject": {"-"}}
	post(path, data, 401, false, "")
	post(path, data, 403, true, "https://other.test")
	post(path, data, 404, true, "")
	post("/add", url.Values{"host": {host}, "target": {"localhost:3000"}, "goProject": {"/tmp/app"}}, 400, true, "")
	if len(h.store.All()) > 0 {
		t.Fatal("invalid binding still created a route")
	}
	post("/add", url.Values{"host": {host}, "target": {"localhost:3000"}, "goProject": {"-"}}, 302, true, "")
	if got := h.store.All()[0].GoProject; got != "-" {
		t.Fatal("create lost binding", got)
	}
	post("/add", url.Values{"host": {host}, "target": {"localhost:4000"}}, 409, true, "")
	post(path, url.Values{"host": {host}}, 400, true, "")
	post(path, url.Values{"host": {host}, "goProject": {"/tmp/app"}}, 400, true, "")
	post(path, url.Values{"host": {host}, "goProject": {""}, "source": {"/tmp/app"}}, 400, true, "")
	if got := h.store.All()[0]; got.GoProject != "-" || got.Target != "localhost:3000" {
		t.Fatal("rejected update mutated route")
	}
	post(path, url.Values{"host": {host}, "goProject": {""}}, 200, true, "")
	if h.store.All()[0].GoProject != "" {
		t.Fatal("failed to restore auto")
	}
	post(path, data, 200, true, "")
	if h.store.All()[0].GoProject != "-" {
		t.Fatal("failed to disable binding")
	}
	r := httptest.NewRequest(http.MethodGet, "https://panel.test"+path, nil)
	r.AddCookie(session)
	w := httptest.NewRecorder()
	h.RuleGoProject(w, r)
	if w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal("accepted GET")
	}
}

func TestRouteProjectHTML(t *testing.T) {
	h := secureTestHandler(t)
	h.templates = map[string]*template.Template{"index": template.Must(template.ParseFiles("templates/layout.html", "templates/index.html"))}
	h.store = storage.NewRuleStore(storage.NewStorage(filepath.Join(t.TempDir(), "rules.json")))
	if err := h.store.CreateWithGoProject("example.test", "localhost:3000", "app"); err != nil {
		t.Fatal(err)
	}
	projects := []goProject{{ID: "app", Name: "Example & Go", Source: "/srv/<script>", Binary: "/opt/app"}}
	body := httptest.NewRecorder()
	h.render(body, nil, "index", map[string]any{"Rules": h.store.All(), "GoProjects": projects, "PanelHosts": map[string]bool{}, "AutoProjects": map[string]string{"example.test": "app"}})
	raw := body.Body.String()
	if body.Code != 200 || strings.Count(raw, `name="goProject"`) != 2 || !strings.Contains(raw, `data-project="app" data-auto="app"`) ||
		!strings.Contains(raw, `action="/rule/go-project"`) || !strings.Contains(raw, "/srv/&lt;script&gt;") || strings.Contains(raw, "/srv/<script>") {
		t.Fatal("route template missing safe selection")
	}
}
