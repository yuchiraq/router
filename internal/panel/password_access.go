package panel

import (
	"net/http"
	"time"
)

func (h *Handler) SavePasswordAccess(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		enabled := r.PostFormValue("enabled")
		password := r.PostFormValue("password")
		if (enabled != "true" && enabled != "false") || len(password) == 0 || len(password) > 72 {
			http.Error(w, "Проверьте пароль и настройку доступа", http.StatusBadRequest)
			return
		}
		if !h.auth.credentialsMu.TryLock() {
			http.Error(w, "Повторите через секунду", http.StatusTooManyRequests)
			return
		}
		defer h.auth.credentialsMu.Unlock()
		ip := clientIPFromRequest(r)
		if _, blocked := h.checkLoginBlocked(ip); blocked {
			http.Error(w, "Слишком много попыток. Попробуйте позже", http.StatusTooManyRequests)
			return
		}
		if !h.isAuthenticated(r) || !h.adminStore.Verify(h.adminStore.Username(), password) {
			h.registerLoginFailure(ip)
			http.Error(w, "Неверный пароль или сеанс завершён", http.StatusUnauthorized)
			return
		}
		if enabled == "false" && !localPasswordLogin(r) && len(h.adminStore.Passkeys()) == 0 {
			http.Error(w, "Сначала добавьте ключ доступа, чтобы сохранить вход в панель", http.StatusConflict)
			return
		}
		if err := h.adminStore.SetPublicPasswordLogin(enabled == "true"); err != nil {
			http.Error(w, "Не удалось сохранить настройку", http.StatusInternalServerError)
			return
		}
		h.clearLoginFailures(ip)
		if enabled == "false" {
			cookie, _ := r.Cookie("router_session")
			h.auth.sessionsMu.Lock()
			for token := range h.auth.sessions {
				if token != cookie.Value {
					delete(h.auth.sessions, token)
				}
			}
			h.auth.sessionsMu.Unlock()
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]any{"publicPasswordLogin": h.adminStore.PublicPasswordLogin(), "savedAt": time.Now().UTC()})
	}).ServeHTTP(w, r)
}
