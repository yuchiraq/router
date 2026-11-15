package storage

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestAdminPasskeyPersistenceAndRevocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	s := NewAdminStore(path, "admin", "test-only-password")
	key := webauthn.Credential{ID: []byte("id"), PublicKey: []byte("public"), Flags: webauthn.CredentialFlags{UserVerified: true}}
	if err := s.AddPasskey("Test key", key); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("Duplicate", key); !errors.Is(err, ErrPasskeyUnavailable) {
		t.Fatal(err)
	}
	s = NewAdminStore(path, "", "")
	if rows := s.Passkeys(); len(rows) != 1 || rows[0].Name != "Test key" || rows[0].UsedAt != nil {
		t.Fatal(rows)
	}
	key.Authenticator.SignCount = 2
	if err := s.RecordPasskeyLogin(key); err != nil || s.Passkeys()[0].UsedAt == nil {
		t.Fatal(err)
	}
	key.Authenticator.CloneWarning = true
	if err := s.RecordPasskeyLogin(key); !errors.Is(err, ErrPasskeyUnavailable) {
		t.Fatal(err)
	}
	if err := s.RemovePasskey(key.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey("New key", key); err != nil {
		t.Fatal(err)
	}
	if !s.Update("admin", "new-test-password") || len(NewAdminStore(path, "", "").Passkeys()) != 0 {
		t.Fatal("changing account credentials must reset passkeys")
	}
}
