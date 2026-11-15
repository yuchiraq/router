package panel

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"router/internal/clog"
	"router/internal/storage"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const passkeyTTL = 2 * time.Minute

type passkeyFlow string

const (
	passkeyLogin    passkeyFlow = "router_key_login"
	passkeyRegister passkeyFlow = "router_key_register"
)

func (f passkeyFlow) path() string {
	if f == passkeyRegister {
		return "/account/passkeys/register/"
	}
	return "/passkeys/login/"
}

type passkeyChallenge struct {
	flow    passkeyFlow
	data    webauthn.SessionData
	ip      string
	session string
	name    string
}

type Passkeys struct {
	origin  string
	webauth *webauthn.WebAuthn
	mu      sync.Mutex
	pending map[string]passkeyChallenge
}

func NewPasskeys(origin string) (*Passkeys, error) {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return nil, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || origin != u.Scheme+"://"+u.Host ||
		(u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "localhost")) {
		return nil, errors.New("set ROUTER_PASSKEY_ORIGIN to the exact HTTPS origin, without a trailing slash")
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyTTL}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: "Router by Qoncept", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return nil, err
	}
	return &Passkeys{origin: origin, webauth: wa, pending: make(map[string]passkeyChallenge)}, nil
}

func (s *Passkeys) available(r *http.Request) bool {
	return s != nil && sameOrigin(r, s.origin) && (secureRequest(r) || localProxy(r))
}

func (s *Passkeys) issue(w http.ResponseWriter, r *http.Request, challenge passkeyChallenge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge.ip = clientIPFromRequest(r)
	if c, err := r.Cookie(string(challenge.flow)); err == nil && s.pending[c.Value].flow == challenge.flow {
		delete(s.pending, c.Value)
	}
	current, byIP := 0, 0
	for key, entry := range s.pending {
		if time.Now().After(entry.data.Expires) {
			delete(s.pending, key)
		} else if entry.flow == challenge.flow {
			current++
			if entry.ip == challenge.ip {
				byIP++
			}
		}
	}
	if current >= 256 || byIP >= 6 {
		return false
	}
	token := rand.Text()
	s.pending[token] = challenge
	http.SetCookie(w, &http.Cookie{Name: string(challenge.flow), Value: token, Path: challenge.flow.path(), HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode, MaxAge: int(passkeyTTL.Seconds())})
	return true
}

func (s *Passkeys) consume(w http.ResponseWriter, r *http.Request, flow passkeyFlow) (passkeyChallenge, bool) {
	if cookie, err := r.Cookie(string(flow)); err == nil {
		s.mu.Lock()
		challenge, ok := s.pending[cookie.Value]
		if ok && challenge.flow == flow {
			delete(s.pending, cookie.Value)
		} else {
			ok = false
		}
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: string(flow), Path: flow.path(), HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
		return challenge, ok && time.Now().Before(challenge.data.Expires)
	}
	return passkeyChallenge{}, false
}

type passkeyUser struct {
	name string
	keys []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return []byte("router-administrator") }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func (h *Handler) passkeyUser() passkeyUser {
	u := passkeyUser{name: h.adminStore.Username()}
	for _, key := range h.adminStore.Passkeys() {
		u.keys = append(u.keys, key.Credential)
	}
	return u
}

func (h *Handler) SetPasskeys(p *Passkeys) { h.passkeys = p }

func (h *Handler) PasskeyStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]bool{"available": h.passkeys.available(r)})
}

func (h *Handler) passkeyMutation(w http.ResponseWriter, r *http.Request) bool {
	if !h.passkeys.available(r) || h.adminStore == nil {
		http.NotFound(w, r)
		return false
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	if r.Header.Get("Origin") != h.passkeys.origin {
		http.Error(w, "Запрос с другого сайта запрещён", http.StatusForbidden)
		return false
	}
	if !protectMutation(w, r) {
		return false
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		http.Error(w, "Ожидается JSON", http.StatusUnsupportedMediaType)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	return true
}

func decodePasskeyInput(w http.ResponseWriter, r *http.Request, target any) bool {
	d := json.NewDecoder(r.Body)
	if err := d.Decode(target); err != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "Некорректный запрос", http.StatusBadRequest)
		return false
	}
	return true
}

func (h *Handler) PasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !h.passkeyMutation(w, r) {
		return
	}
	if _, blocked := h.checkLoginBlocked(clientIPFromRequest(r)); blocked {
		http.Error(w, "Слишком много попыток. Попробуйте позже", http.StatusTooManyRequests)
		return
	}
	options, data, err := h.passkeys.webauth.BeginDiscoverableLogin()
	if err != nil {
		http.Error(w, "Не удалось начать вход", http.StatusServiceUnavailable)
		return
	}
	if !h.passkeys.issue(w, r, passkeyChallenge{flow: passkeyLogin, data: *data}) {
		http.Error(w, "Слишком много попыток. Попробуйте позже", http.StatusTooManyRequests)
		return
	}
	writeJSON(w, options)
}

func (h *Handler) PasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !h.passkeyMutation(w, r) {
		return
	}
	ip := clientIPFromRequest(r)
	if _, blocked := h.checkLoginBlocked(ip); blocked {
		http.Error(w, "Слишком много попыток. Попробуйте позже", http.StatusTooManyRequests)
		return
	}
	challenge, ok := h.passkeys.consume(w, r, passkeyLogin)
	if !ok {
		http.Error(w, "Начните вход заново", http.StatusUnauthorized)
		return
	}
	h.auth.credentialsMu.Lock()
	defer h.auth.credentialsMu.Unlock()
	u := h.passkeyUser()
	_, key, err := h.passkeys.webauth.FinishPasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		if bytes.Equal(userHandle, u.WebAuthnID()) {
			for _, credential := range u.keys {
				if bytes.Equal(credential.ID, rawID) {
					return u, nil
				}
			}
		}
		return nil, storage.ErrPasskeyUnavailable
	}, challenge.data, r)
	if err != nil || key == nil || key.Authenticator.CloneWarning {
		h.registerLoginFailure(ip)
		http.Error(w, "Не удалось войти с ключом доступа", http.StatusUnauthorized)
		return
	}
	if err := h.adminStore.RecordPasskeyLogin(*key); err != nil {
		clog.Errorf("Passkey login persistence: %v", err)
		http.Error(w, "Не удалось сохранить вход. Попробуйте войти по паролю", http.StatusServiceUnavailable)
		return
	}
	if !h.issueSession(w, r) {
		http.Error(w, "Не удалось создать сессию", http.StatusServiceUnavailable)
		return
	}
	h.clearLoginFailures(ip)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) PasskeyList(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if !h.passkeys.available(r) {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		type summary struct {
			ID        string     `json:"id"`
			Name      string     `json:"name"`
			CreatedAt time.Time  `json:"created_at"`
			UsedAt    *time.Time `json:"used_at,omitempty"`
		}
		out := make([]summary, 0)
		for _, key := range h.adminStore.Passkeys() {
			out = append(out, summary{key.ID(), key.Name, key.CreatedAt, key.UsedAt})
		}
		writeJSON(w, out)
	}).ServeHTTP(w, r)
}

func (h *Handler) PasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if !h.passkeyMutation(w, r) {
			return
		}
		var input struct{ Name, Password string }
		if !decodePasskeyInput(w, r, &input) {
			return
		}
		name := strings.TrimSpace(input.Name)
		if name == "" || utf8.RuneCountInString(name) > 60 || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) || len(input.Password) == 0 || len(input.Password) > 72 {
			http.Error(w, "Проверьте название ключа и пароль", http.StatusBadRequest)
			return
		}
		if !h.auth.credentialsMu.TryLock() {
			http.Error(w, "Попробуйте через секунду", http.StatusTooManyRequests)
			return
		}
		defer h.auth.credentialsMu.Unlock()
		ip := clientIPFromRequest(r)
		if _, blocked := h.checkLoginBlocked(ip); blocked {
			http.Error(w, "Слишком много попыток. Попробуйте позже", http.StatusTooManyRequests)
			return
		}
		u := h.passkeyUser()
		if !h.isAuthenticated(r) || !h.adminStore.Verify(u.name, input.Password) {
			h.registerLoginFailure(ip)
			http.Error(w, "Неверный пароль или сеанс завершён", http.StatusUnauthorized)
			return
		}
		if len(u.keys) >= storage.AdminPasskeyLimit {
			http.Error(w, "Достигнут лимит ключей доступа", http.StatusConflict)
			return
		}
		options, data, err := h.passkeys.webauth.BeginRegistration(u, webauthn.WithExclusions(webauthn.Credentials(u.keys).CredentialDescriptors()))
		if err != nil {
			http.Error(w, "Не удалось начать добавление ключа", http.StatusServiceUnavailable)
			return
		}
		cookie, _ := r.Cookie("router_session")
		if !h.passkeys.issue(w, r, passkeyChallenge{flow: passkeyRegister, data: *data, session: cookie.Value, name: name}) {
			http.Error(w, "Попробуйте позже", http.StatusTooManyRequests)
			return
		}
		h.clearLoginFailures(ip)
		writeJSON(w, options)
	}).ServeHTTP(w, r)
}

func (h *Handler) PasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if !h.passkeyMutation(w, r) {
			return
		}
		challenge, ok := h.passkeys.consume(w, r, passkeyRegister)
		cookie, _ := r.Cookie("router_session")
		h.auth.credentialsMu.Lock()
		defer h.auth.credentialsMu.Unlock()
		if !ok || cookie.Value != challenge.session || !h.isAuthenticated(r) {
			http.Error(w, "Начните добавление ключа заново", http.StatusUnauthorized)
			return
		}
		credential, err := h.passkeys.webauth.FinishRegistration(h.passkeyUser(), challenge.data, r)
		if err != nil {
			http.Error(w, "Устройство не подтвердило создание ключа", http.StatusBadRequest)
			return
		}
		switch err := h.adminStore.AddPasskey(challenge.name, *credential); {
		case errors.Is(err, storage.ErrPasskeyUnavailable), errors.Is(err, storage.ErrPasskeyLimit):
			http.Error(w, "Ключ уже добавлен или достигнут лимит", http.StatusConflict)
		case err != nil:
			clog.Errorf("Passkey registration persistence: %v", err)
			http.Error(w, "Не удалось сохранить ключ", http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}).ServeHTTP(w, r)
}

func (h *Handler) PasskeyRevoke(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if !h.passkeyMutation(w, r) {
			return
		}
		var input struct{ ID string }
		if !decodePasskeyInput(w, r, &input) {
			return
		}
		id, err := base64.RawURLEncoding.DecodeString(input.ID)
		if err != nil || len(id) == 0 || len(id) > 1024 {
			http.Error(w, "Некорректный ключ", http.StatusBadRequest)
			return
		}
		h.auth.credentialsMu.Lock()
		defer h.auth.credentialsMu.Unlock()
		if !h.isAuthenticated(r) {
			http.Error(w, "Сеанс завершён", http.StatusUnauthorized)
			return
		}
		switch err := h.adminStore.RemovePasskey(id); {
		case errors.Is(err, storage.ErrPasskeyUnavailable):
			http.NotFound(w, r)
		case err != nil:
			clog.Errorf("Passkey removal persistence: %v", err)
			http.Error(w, "Не удалось удалить ключ", http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}).ServeHTTP(w, r)
}
