package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"router/internal/diagnostics"
)

func TestDiagnosticsAuthorizationAndLifecycle(t *testing.T) {
	h := secureTestHandler(t)
	h.diagnostics = NewDiagnostics()
	done := make(chan struct{})
	h.diagnostics.run = func(ctx context.Context, _ diagnostics.Options) (*diagnostics.Report, error) {
		defer close(done)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	body := `{"target":"example.by","checkPorts":true,"checkWeb":true,"authorized":true,"ports":"22,443"}`
	call := func(path, method, payload string, auth bool, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.test"+path, strings.NewReader(payload))
		r.Header.Set("Origin", origin)
		r.Header.Set("Accept", "application/json")
		if path == "/diagnostics/cancel" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r.Header.Set("Content-Type", "application/json")
		}
		if auth {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		switch path {
		case "/diagnostics/run":
			h.DiagnosticsRun(w, r)
		case "/diagnostics/cancel":
			h.DiagnosticsCancel(w, r)
		default:
			h.DiagnosticsData(w, r)
		}
		return w
	}
	for _, path := range []string{"/diagnostics/run", "/diagnostics/data", "/diagnostics/cancel"} {
		if w := call(path, "POST", body, false, "https://panel.test"); w.Code != 401 {
			t.Fatal(path, w.Code)
		}
	}
	if w := call("/diagnostics/run", "POST", body, true, "https://other.test"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("/diagnostics/run", "POST", strings.ReplaceAll(body, "true", "false"), true, "https://panel.test"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call("/diagnostics/run", "GET", "", true, "https://panel.test"); w.Code != 405 {
		t.Fatal(w.Code)
	}
	w := call("/diagnostics/run", "POST", body, true, "https://panel.test")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var snapshot struct{ Jobs []diagnosticJob }
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil || len(snapshot.Jobs) != 1 {
		t.Fatal(snapshot, err)
	}
	if w := call("/diagnostics/run", "POST", body, true, "https://panel.test"); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if w := call("/diagnostics/cancel", "POST", "id=another-id", true, "https://panel.test"); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if w := call("/diagnostics/cancel", "POST", "id="+snapshot.Jobs[0].ID, true, "https://panel.test"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	<-done
	for i := 0; i < 100; i++ {
		h.diagnostics.mu.Lock()
		active := h.diagnostics.cancel != nil
		h.diagnostics.mu.Unlock()
		if !active {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := h.diagnostics.start(diagnostics.Options{Target: "example.by", CheckWeb: true, Authorized: true}); !errors.Is(err, errDiagnosticsCooldown) {
		t.Fatal(err)
	}
	h.diagnostics.mu.Lock()
	defer h.diagnostics.mu.Unlock()
	if h.diagnostics.jobs[0].State != "cancelled" {
		t.Fatal(h.diagnostics.jobs[0])
	}
}
