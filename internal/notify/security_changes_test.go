package notify

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"router/internal/securitychanges"
	"router/internal/storage"
)

func TestSecurityChangeSummaryOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	store := storage.NewNotificationStore(path)
	cfg := storage.NotificationConfig{Enabled: true, Token: "test", ChatIDs: []int64{123}}
	save := func() {
		t.Helper()
		if err := store.Update(cfg); err != nil {
			t.Fatal(err)
		}
	}
	save()
	transport := &diskTransport{calls: map[string]int{}}
	n := NewTelegramNotifier(store)
	n.client = &http.Client{Transport: transport}
	batch := []securitychanges.Change{
		{Group: "private-group", Key: "private-key", After: "private-value", Kind: "added"},
		{Group: "private-group", Kind: "removed", Before: "private-original"},
		{Group: "private-group", Kind: "changed", Before: "private-original", After: "private-value"},
	}
	securitychanges.Notify(n, batch)
	if len(transport.texts) != 0 {
		t.Fatal("notification sent by default")
	}
	cfg = store.Get()
	cfg.Events["security_changes"] = true
	save()
	if !storage.NewNotificationStore(path).Get().Events["security_changes"] {
		t.Fatal("opt-in lost")
	}
	securitychanges.Notify(n, nil)
	securitychanges.Notify(n, batch)
	if len(transport.texts) != 1 || strings.Contains(transport.texts[0], "private") || !strings.Contains(transport.texts[0], "Добавлено 1 · Изменено 1 · Удалено 1") {
		t.Fatal("wrong summary", transport.texts)
	}
	cfg.QuietHoursOn = true
	cfg.QuietHoursStart = 0
	cfg.QuietHoursEnd = 0
	save()
	securitychanges.Notify(n, batch)
	cfg.QuietHoursOn = false
	cfg.Enabled = false
	save()
	securitychanges.Notify(n, batch)
	if len(transport.texts) != 1 {
		t.Fatal("quiet hours or disabled switch ignored")
	}
}
