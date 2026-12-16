package panel

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"router/internal/history"
)

func historyDays(r *http.Request) int {
	raw := r.URL.Query().Get("days")
	if raw == "" {
		return history.Days
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > history.Days {
		return 0
	}
	return n
}

// DiagnosticsVisits exposes only the local, redacted request log for an
// exact IP. Neither the query nor the stored Host triggers a connection.
func (h *Handler) DiagnosticsVisits(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if h.history == nil {
			http.Error(w, "Журнал запросов недоступен", 503)
			return
		}
		v := r.URL.Query()
		q := history.VisitFilter{IP: v.Get("ip"), Days: historyDays(r), Filter: v.Get("filter")}
		if v.Has("domain") {
			q.Domain = new(v.Get("domain"))
		}
		if v.Has("known") {
			switch v.Get("known") {
			case "0", "1":
				q.Known = new(v.Get("known") == "1")
			default:
				http.Error(w, "Некорректный фильтр домена", 400)
				return
			}
		}
		if v.Has("offset") {
			n, err := strconv.Atoi(v.Get("offset"))
			if err != nil {
				http.Error(w, "Некорректный номер записи", 400)
				return
			}
			q.Offset = n
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		page, err := h.history.Visits(ctx, q, time.Now().UTC())
		switch {
		case errors.Is(err, history.ErrVisitFilter):
			http.Error(w, "Проверьте IP и параметры запроса", 400)
		case err != nil:
			http.Error(w, "Не удалось прочитать журнал запросов", 503)
		default:
			writeJSON(w, page)
		}
	}).ServeHTTP(w, r)
}
