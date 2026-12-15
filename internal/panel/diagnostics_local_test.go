package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/storage"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestDiagnosticsLocalAuthorizationAndRedaction(t *testing.T) {
	h := secureTestHandler(t)
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	call := func(method string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.test/diagnostics/local", nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Origin", "https://panel.test")
		if auth {
			r.AddCookie(cookie)
		}
		r = r.WithContext(context.WithValue(r.Context(), http.ServerContextKey, &http.Server{Addr: "127.0.0.1:8162"}))
		w := httptest.NewRecorder()
		h.DiagnosticsLocal(w, r)
		return w
	}
	if w := call("GET", false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := call("POST", true); w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Fatal(w.Code, w.Header())
	}
	dir := t.TempDir()
	h.store = storage.NewRuleStore(storage.NewStorage(filepath.Join(dir, "rules.json")))
	if err := h.store.Add("private-site.test", "http://private-upstream.test/private-path?token=private-token"); err != nil {
		t.Fatal(err)
	}
	h.notifyStore = storage.NewNotificationStore(filepath.Join(dir, "notifications.json"))
	cfg := storage.NotificationConfig{Enabled: true, Token: "private-token", WebhookSecret: "private-secret", KnownChatIDs: []int64{123456789}}
	if err := h.notifyStore.Update(cfg); err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(dir, "backup.json")
	if err := os.WriteFile(backups, []byte(`{"jobs":[{"name":"private-job","enabled":true,"sources":["private-source"]}],"lastError":"private-path"}`), 0600); err != nil {
		t.Fatal(err)
	}
	h.backupStore = storage.NewBackupStore(backups)
	h.ipStore = storage.NewIPReputationStore(dir) // Reading a directory fails and the error contains its path.
	if h.ipStore.LastError() == "" {
		t.Fatal("expected a storage error")
	}
	var err error
	h.passkeys, err = NewPasskeys("https://private-panel.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.adminStore.SetPublicPasswordLogin(true); err != nil {
		t.Fatal(err)
	}
	key := webauthn.Credential{ID: []byte("private-id"), PublicKey: []byte("private-key"), Flags: webauthn.CredentialFlags{UserVerified: true}}
	if err := h.adminStore.AddPasskey("private-name", key); err != nil {
		t.Fatal(err)
	}
	w := call("GET", true)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal(w.Code, w.Header())
	}
	for _, secret := range []string{"private-", "test-password-123", "123456789", cookie.Value, storage.AdminPasskey{Credential: key}.ID(), filepath.Base(filepath.Dir(dir))} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("report leaked %q", secret)
		}
	}
	var report localReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil || report.CheckedAt.IsZero() {
		t.Fatal(err, report.CheckedAt)
	}
	expected := map[string]string{
		"panel.bind": "ok", "auth.password": "medium", "auth.passkeys": "low",
		"routes.transport": "medium", "backups.schedule": "medium",
		"telegram.recipients": "high", "ip.persistence": "medium",
	}
	for _, c := range report.Checks {
		if expected[c.ID] != c.Level || c.Title == "" || c.Scope == "" || c.Evidence == "" || c.Verify == "" || c.Level != "ok" && c.Fix == "" {
			t.Fatalf("incomplete or unexpected check %+v", c)
		}
		delete(expected, c.ID)
	}
	if len(expected) != 0 {
		t.Fatal(expected)
	}
	if !h.store.All()[0].LastAccess.IsZero() {
		t.Fatal("inspection must not update route access times")
	}
	if err := h.adminStore.SetPublicPasswordLogin(false); err != nil {
		t.Fatal(err)
	}
	key.ID = []byte("second-key")
	if err := h.adminStore.AddPasskey("another-device", key); err != nil {
		t.Fatal(err)
	}
	cfg.ChatIDs = []int64{42}
	if err := h.notifyStore.Update(cfg); err != nil {
		t.Fatal(err)
	}
	for _, c := range []localCheck{h.passwordCheck(), h.passkeyCheck(), h.recipientCheck()} {
		if c.Level != "ok" {
			t.Fatal(c)
		}
	}
	h.invalidateSession(cookie.Value)
	if w := call("GET", true); w.Code != 401 {
		t.Fatal(w.Code)
	}
}

func TestDiagnosticsLocalAddresses(t *testing.T) {
	if panelBindCheck(nil).Level != "unknown" {
		t.Fatal("missing server context")
	}
	for addr, want := range map[string]string{
		":8162": "high", "0.0.0.0:8162": "high", "[::]:8162": "high", "10.0.0.1:8162": "high",
		"panel.test:8162": "unknown", "[::1]:8162": "ok", "127.0.0.2:8162": "ok",
	} {
		if c := panelBindCheck(&http.Server{Addr: addr}); c.Level != want {
			t.Error(addr, c)
		}
	}
	h := &Handler{store: storage.NewRuleStore(storage.NewStorage(filepath.Join(t.TempDir(), "rules.json")))}
	if h.routeTransportCheck().Level != "info" {
		t.Fatal("empty routes")
	}
	add := func(i int, target string) {
		t.Helper()
		if err := h.store.Add(fmt.Sprintf("site-%04d.test", i), target); err != nil {
			t.Fatal(err)
		}
	}
	for i, target := range []string{"https://secure.test", "http://[::1]:1234", "LOCALHOST:1699", "127.0.0.1:99", "http://[::ffff:127.0.0.1]"} {
		add(i, target)
	}
	if c := h.routeTransportCheck(); c.Level != "ok" {
		t.Fatal(c)
	}
	add(5, "unsupported://invalid.test")
	if c := h.routeTransportCheck(); c.Level != "unknown" {
		t.Fatal(c)
	}
	for i := 6; i < 16; i++ {
		add(i, "10.0.0.1:80")
	}
	if c := h.routeTransportCheck(); c.Level != "medium" || !strings.Contains(c.Evidence, "6, 7, 8, 9, 10, 11, 12, 13 и ещё 3.") {
		t.Fatal(c)
	}
}

func TestDiagnosticsLocalBackupSchedules(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		age     time.Duration
		enabled bool
		want    string
	}{
		{time.Hour, true, "ok"}, {2 * time.Hour, true, "medium"}, {-time.Hour, true, "unknown"}, {3 * time.Hour, false, "info"},
	} {
		h := &Handler{backupStore: storage.NewBackupStore(filepath.Join(t.TempDir(), "backup.json"))}
		h.backupStore.UpsertJob(storage.BackupJob{Sources: []string{"source"}, DestinationDir: "destination", IntervalMinutes: 60, Enabled: tc.enabled, LastRunAt: now.Add(-tc.age)})
		if c := h.backupCheck(now); c.Level != tc.want {
			t.Error(tc, c)
		}
	}
}

func TestDiagnosticsLocalIncompleteData(t *testing.T) {
	h := secureTestHandler(t)
	for _, c := range []localCheck{h.recipientCheck(), h.routeTransportCheck(), h.backupCheck(time.Now()), h.reputationCheck()} {
		if c.Level != "unknown" {
			t.Errorf("unavailable store must not count as a pass: %+v", c)
		}
	}
	if err := h.adminStore.SetPublicPasswordLogin(true); err != nil {
		t.Fatal(err)
	}
	if h.passwordCheck().Level != "info" || h.passkeyCheck().Level != "info" {
		t.Fatal("no HTTPS origin configured")
	}
	h.notifyStore = storage.NewNotificationStore(filepath.Join(t.TempDir(), "notify.json"))
	for _, tc := range []struct {
		cfg  storage.NotificationConfig
		want string
	}{
		{storage.NotificationConfig{Token: "token", KnownChatIDs: []int64{12}}, "info"},
		{storage.NotificationConfig{Enabled: true, Token: "token"}, "medium"},
		{storage.NotificationConfig{Enabled: true, ChatIDs: []int64{12}}, "medium"},
	} {
		if err := h.notifyStore.Update(tc.cfg); err != nil {
			t.Fatal(err)
		}
		if c := h.recipientCheck(); c.Level != tc.want {
			t.Error(c)
		}
	}
}
