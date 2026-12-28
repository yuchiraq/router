package panel

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"router/internal/linehistory"
	"strconv"
	"strings"
	"time"
)

func (h *Handler) SetSpeedTest(test *SpeedTest) { h.speedTest = test }

func speedBody(w http.ResponseWriter, r *http.Request, target any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "Некорректные параметры замера.", http.StatusBadRequest)
		return false
	}
	return true
}

func (h *Handler) SpeedTest(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		s := h.speedTest
		if s == nil {
			http.Error(w, "Тест скорости не настроен.", http.StatusServiceUnavailable)
			return
		}
		var err error
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			var p struct {
				Server string `json:"server"`
			}
			if r.ContentLength != 0 {
				if !speedBody(w, r, &p) {
					return
				}
				if p.Server == "" {
					http.Error(w, "Выберите узел.", http.StatusBadRequest)
					return
				}
			}
			err = s.launch(p.Server, time.Time{}, false)
		case http.MethodDelete:
			s.stop()
		case http.MethodPut:
			if s.history == nil || s.panelOnly {
				w.Header().Set("Allow", "GET, POST, DELETE")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var cfg linehistory.Settings
			if !speedBody(w, r, &cfg) {
				return
			}
			err = s.save(cfg)
		default:
			w.Header().Set("Allow", "GET, POST, PUT, DELETE")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch err {
		case nil:
			if r.Method == http.MethodPost {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusAccepted)
			}
			writeJSON(w, s.status())
		case errSpeedBusy:
			http.Error(w, "Тест уже выполняется.", http.StatusConflict)
		case errSpeedCooldown:
			http.Error(w, "Подождите перед повторным запуском.", http.StatusTooManyRequests)
		case errSpeedChoice:
			http.Error(w, "Проверьте выбранный узел, название провайдера и скорость тарифа.", http.StatusBadRequest)
		case errSpeedStore:
			http.Error(w, "Не удалось записать данные замера.", http.StatusServiceUnavailable)
		default:
			http.Error(w, "Тест скорости не настроен.", http.StatusServiceUnavailable)
		}
	}).ServeHTTP(w, r)
}

func (h *Handler) SpeedHistory(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if h.speedTest == nil || h.speedTest.history == nil {
			http.Error(w, "История замеров недоступна.", http.StatusServiceUnavailable)
			return
		}
		query := r.URL.Query()
		days := 7
		if query.Has("days") {
			days, _ = strconv.Atoi(query.Get("days"))
		}
		server, format, mode := query.Get("server"), query.Get("format"), query.Get("mode")
		if days < 1 || days > linehistory.Days || len(server) > 256 || strings.ContainsAny(server, "\r\n\x00") ||
			(format != "" && format != "csv" && format != "json") || (mode != "" && mode != "auto") {
			http.Error(w, "Проверьте период, узел и формат выгрузки.", http.StatusBadRequest)
			return
		}
		report, err := h.speedTest.history.History(days, server, mode == "auto")
		if err != nil {
			http.Error(w, "Не удалось прочитать историю замеров.", http.StatusServiceUnavailable)
			return
		}
		if format == "csv" {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="router-speed-`+report.From+"_"+report.To+`.csv"`)
			if err = linehistory.WriteCSV(w, report); err != nil {
				log.Printf("Speed history CSV: %v", err)
			}
			return
		}
		writeJSON(w, report)
	}).ServeHTTP(w, r)
}
