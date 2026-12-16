package panel

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"router/internal/clog"
	"router/internal/diagnostics"
)

var errDiagnosticsBusy = errors.New("diagnostics already running")
var errDiagnosticsCooldown = errors.New("diagnostics cooldown")

type diagnosticJob struct {
	ID        string              `json:"id"`
	State     string              `json:"state"`
	Target    string              `json:"target"`
	StartedAt time.Time           `json:"startedAt"`
	Error     string              `json:"error,omitempty"`
	Report    *diagnostics.Report `json:"report,omitempty"`
}

type Diagnostics struct {
	mu       sync.Mutex
	jobs     []diagnosticJob
	cancel   context.CancelFunc
	next     time.Time
	run      func(context.Context, diagnostics.Options) (*diagnostics.Report, error)
	onReport func(*diagnostics.Report)
}

func NewDiagnostics() *Diagnostics { return &Diagnostics{run: diagnostics.Run} }

func (d *Diagnostics) snapshot() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	remaining := max(time.Duration(0), time.Until(d.next))
	return map[string]any{"jobs": append([]diagnosticJob{}, d.jobs...), "retryIn": int((remaining + time.Second - 1) / time.Second)}
}

func (d *Diagnostics) start(options diagnostics.Options) error {
	if err := diagnostics.Validate(options); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		return errDiagnosticsBusy
	}
	if time.Now().Before(d.next) {
		return errDiagnosticsCooldown
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	d.cancel = cancel
	id := rand.Text()
	d.jobs = append([]diagnosticJob{{ID: id, State: "running", Target: strings.TrimSpace(options.Target), StartedAt: time.Now().UTC()}}, d.jobs...)
	d.jobs = d.jobs[:min(len(d.jobs), 10)]
	go func() {
		defer cancel()
		report, err := d.run(ctx, options)
		d.mu.Lock()
		defer d.mu.Unlock()
		job := &d.jobs[0]
		job.Report = report
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			job.State = "cancelled"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			job.State = "failed"
			job.Error = "Проверка остановлена через 60 секунд. Результаты могут быть неполными"
		case err != nil:
			job.State = "failed"
			job.Error = err.Error()
		default:
			job.State = "done"
			if d.onReport != nil && report != nil {
				d.onReport(report)
			}
		}
		d.cancel = nil
		d.next = time.Now().Add(15 * time.Second)
	}()
	return nil
}

func (d *Diagnostics) stop(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel == nil || len(d.jobs) == 0 || d.jobs[0].ID != id {
		return false
	}
	d.jobs[0].State = "stopping"
	d.cancel()
	return true
}

func (h *Handler) DiagnosticsPage(w http.ResponseWriter, r *http.Request) {
	h.serveStaticAuth("internal/panel/static/diagnostics.html").ServeHTTP(w, r)
}

func (h *Handler) DiagnosticsData(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.diagnostics == nil {
			http.Error(w, "Диагностика недоступна", 503)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		writeJSON(w, h.diagnosticSnapshot())
	}).ServeHTTP(w, r)
}

func (h *Handler) DiagnosticsRun(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if h.diagnostics == nil {
			http.Error(w, "Диагностика недоступна", 503)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "Ожидается JSON", 415)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var options diagnostics.Options
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&options) != nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "Некорректный запрос", 400)
			return
		}
		switch err := h.diagnostics.start(options); {
		case errors.Is(err, errDiagnosticsBusy):
			http.Error(w, "Уже идёт проверка. Дождитесь её завершения или отмените", 409)
		case errors.Is(err, errDiagnosticsCooldown):
			w.Header().Set("Retry-After", "15")
			http.Error(w, "Подождите 15 секунд между проверками", 429)
		case err != nil:
			http.Error(w, err.Error(), 400)
		default:
			clog.Infof("Administrator started authorized diagnostics for %s", strings.TrimSpace(options.Target))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(202)
			writeJSON(w, h.diagnosticSnapshot())
		}
	}).ServeHTTP(w, r)
}

func (h *Handler) DiagnosticsCancel(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if h.diagnostics == nil {
			http.Error(w, "Диагностика недоступна", 503)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if !h.diagnostics.stop(r.PostFormValue("id")) {
			http.Error(w, "Проверка уже завершена", 409)
			return
		}
		writeJSON(w, h.diagnosticSnapshot())
	}).ServeHTTP(w, r)
}
