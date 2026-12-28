package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGoProjectChangesOnlyBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	s := NewRuleStore(NewStorage(path))
	const host = "app.test"
	if err := s.CreateWithGoProject(host, "127.0.0.1:8080", "app"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRuleMaintenance(host, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMaintenanceMode(true); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateWithGoProject(host, "example.test:8090", "other"); !errors.Is(err, ErrRuleExists) {
		t.Fatal("duplicate route", err)
	}
	if err := s.SetGoProject("missing.test", "app"); !errors.Is(err, ErrRuleNotFound) {
		t.Fatal("missing route", err)
	}
	before := s.rules[host]
	before.HealthCheckedAt = time.Now()
	before.ServiceDown = true
	before.healthFailures = 2
	before.healthRevision = 3
	saved := s.All()[0]
	if saved.GoProject != "app" || saved.Target != "127.0.0.1:8080" {
		t.Fatal("changed original route")
	}
	for _, id := range []string{"-", "", "project2"} {
		if err := s.SetGoProject(host, id); err != nil {
			t.Fatal(err)
		}
		actual := s.All()[0]
		if s.rules[host] != before || actual.GoProject != id || actual.Target != saved.Target || !actual.Maintenance || !actual.ServiceDown || actual.Traffic != saved.Traffic ||
			actual.healthGeneration != saved.healthGeneration || actual.healthFailures != 2 || actual.healthRevision != 3 || actual.LastAccess != saved.LastAccess || actual.HealthCheckedAt != saved.HealthCheckedAt {
			t.Fatal("runtime state changed")
		}
		loaded, paused, err := NewStorage(path).Load()
		if err != nil || !paused || !loaded[host].Maintenance || loaded[host].GoProject != id {
			t.Fatal("binding not persisted", err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGoProject(host, "new"); err == nil || s.All()[0].GoProject != "project2" {
		t.Fatal("failed save changed existing binding")
	}
	if err := s.CreateWithGoProject("new.test", "localhost:8080", "new"); err == nil || len(s.All()) != 1 {
		t.Fatal("partial route left behind")
	}
}
