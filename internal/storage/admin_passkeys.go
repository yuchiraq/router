package storage

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const AdminPasskeyLimit = 10

var ErrPasskeyUnavailable = errors.New("passkey unavailable")
var ErrPasskeyLimit = errors.New("too many passkeys")

type AdminPasskey struct {
	Name       string              `json:"name"`
	CreatedAt  time.Time           `json:"created_at"`
	UsedAt     *time.Time          `json:"used_at,omitempty"`
	Credential webauthn.Credential `json:"credential"`
}

func (p AdminPasskey) ID() string { return base64.RawURLEncoding.EncodeToString(p.Credential.ID) }

func (s *AdminStore) Passkeys() []AdminPasskey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.cfg.Passkeys)
}

func (s *AdminStore) AddPasskey(name string, credential webauthn.Credential) error {
	return s.editPasskeys(func(keys []AdminPasskey) ([]AdminPasskey, error) {
		if len(keys) >= AdminPasskeyLimit {
			return nil, ErrPasskeyLimit
		}
		if len(credential.ID) == 0 || len(credential.PublicKey) == 0 || !credential.Flags.UserVerified || keyIndex(keys, credential.ID) != -1 {
			return nil, ErrPasskeyUnavailable
		}
		return append(keys, AdminPasskey{Name: name, CreatedAt: time.Now().UTC(), Credential: credential}), nil
	})
}

func (s *AdminStore) RemovePasskey(id []byte) error {
	return s.editPasskeys(func(keys []AdminPasskey) ([]AdminPasskey, error) {
		pos := keyIndex(keys, id)
		if pos == -1 {
			return nil, ErrPasskeyUnavailable
		}
		return slices.Delete(keys, pos, pos+1), nil
	})
}

func (s *AdminStore) RecordPasskeyLogin(credential webauthn.Credential) error {
	return s.editPasskeys(func(keys []AdminPasskey) ([]AdminPasskey, error) {
		pos := keyIndex(keys, credential.ID)
		if pos == -1 || credential.Authenticator.CloneWarning {
			return nil, ErrPasskeyUnavailable
		}
		now := time.Now().UTC()
		keys[pos].UsedAt, keys[pos].Credential = &now, credential
		return keys, nil
	})
}

func keyIndex(keys []AdminPasskey, id []byte) int {
	return slices.IndexFunc(keys, func(key AdminPasskey) bool { return bytes.Equal(key.Credential.ID, id) })
}

func (s *AdminStore) editPasskeys(edit func([]AdminPasskey) ([]AdminPasskey, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.cfg
	keys, err := edit(slices.Clone(cfg.Passkeys))
	if err != nil {
		return err
	}
	cfg.Passkeys = keys
	if err := s.saveConfig(cfg); err != nil {
		return err
	}
	s.cfg = cfg
	return nil
}
