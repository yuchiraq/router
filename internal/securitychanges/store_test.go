package securitychanges

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"router/internal/history"
)

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	h, err := history.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func record(t *testing.T, s *Store, at time.Time, f Facts) []Change {
	t.Helper()
	rows, err := s.Record(t.Context(), at, f)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestRecordLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	now := time.Now().UTC().Truncate(time.Second)
	second := now.Add(-time.Hour)
	first := second.Add(-time.Hour)
	expected := []Change{
		{At: second, Group: "ports", Key: "443", Kind: "added", After: "tcp"},
		{At: second, Group: "ports", Key: "80", Kind: "removed", Before: "tcp"},
		{At: second, Group: "ssh", Key: "config", Kind: "changed", Before: "old", After: "new"},
	}
	t.Run("observations", func(t *testing.T) {
		s := openStore(t, dir)
		baseline := Facts{"ports": {"80": "tcp"}, "ssh": {"config": "old"}, "services": {"app": "active"}, "certs": {}}
		if got := record(t, s, first, baseline); len(got) != 0 {
			t.Fatal("baseline should be silent", got)
		}
		after := Facts{"ports": {"443": "tcp"}, "ssh": {"config": "new"}, "services": nil, "new-group": {"pkg": "v1"}}
		if got := record(t, s, second, after); !slices.Equal(got, expected) {
			t.Fatal(got)
		}
		if got := record(t, s, second, baseline); len(got) != 0 {
			t.Fatal("replay", got)
		}
		if got := record(t, s, first, baseline); len(got) != 0 {
			t.Fatal("stale", got)
		}
		if got := record(t, s, second.Add(time.Minute), after); len(got) != 0 {
			t.Fatal("repeat", got)
		}
		if got := record(t, s, second.Add(time.Second), Facts{"ports": {}}); len(got) != 0 {
			t.Fatal("late change after a matching observation", got)
		}
	})
	t.Run("restart", func(t *testing.T) {
		s := openStore(t, dir)
		got, err := s.Recent(t.Context(), 0)
		if err != nil {
			t.Fatal(err)
		}
		slices.Reverse(got)
		if !slices.Equal(got, expected) {
			t.Fatal("history across reopen", got)
		}
		added := record(t, s, now, Facts{"services": {}, "certs": {"site": ""}, "ports": {"443": "tcp"}})
		if len(added) != 2 || added[0].Group != "certs" || added[0].Kind != "added" || added[1].Group != "services" || added[1].Kind != "removed" {
			t.Fatal(added)
		}
		latest, err := s.Recent(t.Context(), 1)
		if err != nil || len(latest) != 1 || latest[0] != added[1] {
			t.Fatal(latest, err)
		}
		var version int
		if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 1 {
			t.Fatal("history version", err, version)
		}
	})
}

func TestRecordAtomic(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	record(t, s, now.Add(-time.Hour), Facts{"ssh": {"status": "v1"}})
	for _, f := range []Facts{{"ssh": {"status": "v2"}, "bad": {strings.Repeat("x", 513): "secret"}}, {"ssh": {"status": "\nsecret"}}, {"": {}}} {
		if _, err := s.Record(t.Context(), now, f); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid input: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Record(ctx, now, Facts{"ssh": {}}); err == nil {
		t.Fatal("cancelled context")
	}
	if _, err := s.db.Exec(`CREATE TRIGGER security_abort BEFORE INSERT ON security_changes BEGIN SELECT RAISE(ABORT,'rollback test'); END;`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Record(t.Context(), now, Facts{"ssh": {"status": "v2"}}); err == nil || len(got) != 0 {
		t.Fatal("failed commit should not notify")
	}
	if _, err := s.db.Exec("DROP TRIGGER security_abort"); err != nil {
		t.Fatal(err)
	}
	got := record(t, s, now, Facts{"ssh": {"status": "v3"}})
	if len(got) != 1 || got[0].Before != "v1" {
		t.Fatal(got)
	}
}

func TestRecordRetentionAndSimultaneousReplay(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	s := openStore(t, dir)
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	now := time.Now().UTC()
	old := now.Add(-retention - 2*time.Hour)
	record(t, s, old, Facts{"services": {}})
	record(t, s, old.Add(time.Hour), Facts{"services": {"a": "v1"}})
	var wg sync.WaitGroup
	for _, st := range []*Store{s, other, s, other} {
		wg.Go(func() {
			if _, err := st.Record(t.Context(), now, Facts{"services": {"a": "v2"}}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got, err := s.Recent(t.Context(), 100)
	if err != nil || len(got) != 1 || got[0].Before != "v1" || got[0].After != "v2" {
		t.Fatal(got, err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM security_changes").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestRecordBoundedHistory(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	record(t, s, now.Add(-time.Hour), Facts{"ports": {}})
	if _, err := s.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<?)
        INSERT INTO security_changes(at_ns,category,item,kind,previous,current)
        SELECT ?,'group',i,'added','','v1' FROM n`, maxChanges+10, now.Add(-time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	record(t, s, now, Facts{"ports": {"443": "tcp"}})
	rows, err := s.Recent(t.Context(), maxChanges)
	if err != nil || len(rows) != 1000 || rows[0].Key != "443" {
		t.Fatal(len(rows), err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM security_changes").Scan(&count); err != nil || count != maxChanges {
		t.Fatal(count, err)
	}
}

func TestRequiresPrivateHistory(t *testing.T) {
	dir := t.TempDir()
	if s, err := Open(dir); err == nil {
		s.Close()
		t.Fatal("missing history file accepted")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "router.sqlite")
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir); err == nil {
		s.Close()
		t.Fatal("symlink accepted")
	}
}
