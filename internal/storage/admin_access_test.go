package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPasswordAccessPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	s := NewAdminStore(path, "admin", "test-password-123")
	if s.PublicPasswordLogin() {
		t.Fatal("not disabled by default")
	}
	if err := s.SetPublicPasswordLogin(true); err != nil {
		t.Fatal(err)
	}
	s = NewAdminStore(path, "", "")
	if !s.PublicPasswordLogin() {
		t.Fatal("not persisted")
	}
	if !s.Update("newname", "new-password-123") || !s.PublicPasswordLogin() {
		t.Fatal("lost policy on password change")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPublicPasswordLogin(false); err == nil || !s.PublicPasswordLogin() {
		t.Fatal("failure changed memory")
	}
}
