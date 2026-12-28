package panel

import (
	"errors"
	"net/http"
	"strings"

	"router/internal/storage"
)

// Route settings only accept IDs from the local registry. Source trees and
// executable paths are display-only and are never taken from an HTTP request.
func routeGoProject(r *http.Request, optional bool, projects []goProject) (string, bool) {
	if r.URL.Query().Has("goProject") || r.ParseForm() != nil {
		return "", false
	}
	values, ok := r.PostForm["goProject"]
	if !ok {
		return "", optional
	}
	if len(values) != 1 {
		return "", false
	}
	id := values[0]
	if id == "" || id == "-" {
		return id, true
	}
	if strings.ContainsAny(id, "/\\\x00") || id == ".." || id == "." {
		return "", false
	}
	for _, p := range projects {
		if p.ID == id {
			return id, true
		}
	}
	return "", false
}

func (h *Handler) createRoute(w http.ResponseWriter, r *http.Request, host, target string) {
	id, ok := routeGoProject(r, true, availableGoProjects())
	if !ok {
		http.Error(w, "Выберите доступный проект Go из списка.", http.StatusBadRequest)
		return
	}
	err := h.store.CreateWithGoProject(host, target, id)
	switch {
	case errors.Is(err, storage.ErrRuleExists):
		http.Error(w, "Маршрут с таким доменом уже существует", http.StatusConflict)
	case err != nil:
		http.Error(w, "Не удалось сохранить маршрут на диск", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

// RuleGoProject updates a binding without replacing the live routing rule.
func (h *Handler) RuleGoProject(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		id, ok := routeGoProject(r, false, availableGoProjects())
		host := r.PostForm.Get("host")
		if !ok || len(r.PostForm["host"]) != 1 || host == "" || len(r.PostForm) != 2 || r.URL.RawQuery != "" {
			http.Error(w, "Укажите маршрут и выберите доступный проект Go.", http.StatusBadRequest)
			return
		}
		err := h.store.SetGoProject(host, id)
		switch {
		case errors.Is(err, storage.ErrRuleNotFound):
			http.Error(w, "Маршрут не найден.", http.StatusNotFound)
		case err != nil:
			http.Error(w, "Не удалось сохранить привязку проекта. Изменения не применены.", http.StatusInternalServerError)
		case strings.Contains(r.Header.Get("Accept"), "application/json"):
			writeJSON(w, map[string]string{"goProject": id})
		default:
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
	}).ServeHTTP(w, r)
}
