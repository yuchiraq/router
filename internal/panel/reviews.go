package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"time"

	"router/internal/clog"
	"router/internal/inventory"
)

const reviewInterval = 15 * time.Minute
const reviewLimit = 96

type reviewRow struct {
	inventory.Check
	Domain string    `json:"domain"`
	Source string    `json:"source"`
	At     time.Time `json:"at"`
	Change string    `json:"change,omitempty"`
}

type reviewTotals struct {
	At         time.Time `json:"at"`
	Manual     bool      `json:"manual"`
	Total      int       `json:"total"`
	Issues     int       `json:"issues"`
	Unknown    int       `json:"unknown"`
	New        int       `json:"new"`
	Fixed      int       `json:"fixed"`
	Comparable bool      `json:"comparable"`
}
type reviewSnapshot struct {
	certificateNames []inventory.CertificateName // only the scoped map exposes these entries
	host             *inventory.HostInventory    // only returned with the authenticated map and network views
	Rows             []reviewRow                 `json:"rows"`
	History          []reviewTotals              `json:"history"`
	SaveError        bool                        `json:"saveError"`
}

// Published snapshots are immutable. Never hold the readers' mutex during I/O.
type reviewMonitor struct {
	collectNames func(time.Time) []inventory.CertificateName
	running      sync.Mutex
	mu           sync.RWMutex
	last         *reviewSnapshot
	collect      func(time.Time) []reviewRow
	collectHost  func(time.Time) *inventory.HostInventory
	historyFile  string
	lastManual   time.Time
}

func (m *reviewMonitor) snapshot() *reviewSnapshot {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.last
}

func (m *reviewMonitor) localHost(now time.Time) *inventory.HostInventory {
	s := m.snapshot()
	if s == nil || s.host == nil || now.Sub(s.host.At) > 2*reviewInterval || s.host.At.After(now.Add(time.Minute)) {
		return nil
	}
	return s.host
}

func (h *Handler) StartReviews(ctx context.Context, panel *http.Server, dependencySums string) {
	m := &reviewMonitor{historyFile: "diagnostics-history.json",
		collectNames: h.cachedCertificateNames,
		collectHost:  func(now time.Time) *inventory.HostInventory { return inventory.LocalHost(ctx, now) },
		collect:      func(now time.Time) []reviewRow { return h.collectReview(panel, now, dependencySums) }}
	h.reviews = m
	go func() {
		// Give the existing health monitor time to collect its first samples.
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				m.run(false)
				timer.Reset(reviewInterval)
			}
		}
	}()
}

func (h *Handler) collectReview(panel *http.Server, now time.Time, dependencySums string) []reviewRow {
	rows := []reviewRow{}
	add := func(domain, source string, at time.Time, checks ...inventory.Check) {
		for _, check := range checks {
			rows = append(rows, reviewRow{Check: check, Domain: domain, Source: source, At: at})
		}
	}
	add("", "Router", now, releaseChecks(dependencySums)...)
	add("", "Router", now, checkPanelGuards(panel.Handler))
	for _, check := range h.localChecks(panel, now) {
		if check.ID != "routes.transport" {
			add("", "Router", now, check)
		}
	}
	seen := make(map[string]bool)
	for _, rule := range h.store.All() {
		name := rule.Host
		if host, _, err := net.SplitHostPort(name); err == nil {
			name = host
		}
		domain := inventoryHost(name)
		if domain == "" {
			continue
		}
		add(domain, "Router", now, transportReview(serviceOrigin(rule.Target)))
		if !seen[domain] && net.ParseIP(domain) == nil {
			seen[domain] = true
			add(domain, "TLS", now, inventory.ReviewCertificates("certs", domain, now)...)
		}
		// No additional request. The direct service may differ from the
		// response that went through the public HTTPS reverse proxy.
		if rule.ServiceDown || rule.HealthError != "" || now.Sub(rule.HealthCheckedAt) > time.Minute {
			continue
		}
		origin := serviceOrigin(rule.Target)
		if origin == "" {
			continue
		}
		for _, c := range rule.ServiceHTML {
			c.Scope = origin
			add(domain, "Сервис", rule.HealthCheckedAt.UTC(), c)
		}
	}
	return rows
}

// Exercise the installed middleware and read-only routes inside this process.
// No sockets, credentials, cookies or attempted logins are involved.
func checkPanelGuards(handler http.Handler) inventory.Check {
	c := inventory.Check{ID: "panel.guards", Scope: "Панель", Title: "Защита данных без входа",
		Verify: "Повторите самопроверку после обновления Router. Все закрытые обработчики должны вернуть 401 без сессии."}
	paths := []string{"/diagnostics/map", "/diagnostics/local", "/diagnostics/history", "/diagnostics/visits", "/diagnostics/data", "/account/data", "/backups/data", "/settings/data", "/notifications/data"}
	for _, path := range paths {
		req := httptest.NewRequest(http.MethodGet, "https://router.invalid"+path, nil)
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Cache-Control") != "no-store" {
			c.Level = "high"
			c.Evidence = fmt.Sprintf("Обработчик %s вернул HTTP %d или не запретил кэширование.", path, rec.Code)
			c.Fix = "Ограничьте доступ к панели и проверьте регистрацию маршрута, обязательную сессию и Cache-Control."
			return c
		}
	}
	c.Level = "ok"
	c.Evidence = fmt.Sprintf("Все %d обработчиков в процессе Router вернули 401 и no-store. Внешний прокси не проверялся.", len(paths))
	return c
}

func isIssue(level string) bool {
	return level == "critical" || level == "high" || level == "medium" || level == "low"
}

func summarizeReview(rows []reviewRow, old *reviewSnapshot, now time.Time, manual bool) reviewTotals {
	type key struct{ Domain, Source, Scope, ID string }
	identify := func(row reviewRow) key { return key{row.Domain, row.Source, row.Scope, row.ID} }
	before := map[key]string{}
	count := map[key]int{}
	totals := reviewTotals{At: now, Manual: manual, Total: len(rows), Comparable: old != nil}
	if old != nil {
		for _, row := range old.Rows {
			k := identify(row)
			if _, exists := before[k]; exists {
				before[k] = "ambiguous"
			} else {
				before[k] = row.Level
			}
		}
	}
	for _, row := range rows {
		count[identify(row)]++
	}
	for i, row := range rows {
		if row.Level == "unknown" {
			totals.Unknown++
		}
		if isIssue(row.Level) {
			totals.Issues++
		}
		k := identify(row)
		level, known := before[k]
		if !known || count[k] != 1 || level == "ambiguous" {
			continue
		}
		switch {
		case isIssue(level) && row.Level == "ok":
			totals.Fixed++
			rows[i].Change = "fixed"
		case level == "ok" && isIssue(row.Level):
			totals.New++
			rows[i].Change = "new"
		}
	}
	return totals
}

func (m *reviewMonitor) run(manual bool) bool {
	if !m.running.TryLock() {
		return false
	}
	defer m.running.Unlock()
	now := time.Now().UTC()
	old := m.snapshot()
	if manual {
		if now.Sub(m.lastManual) < 10*time.Second {
			return false
		}
		m.lastManual = now
	} else if old != nil && now.Sub(old.History[0].At) < time.Minute {
		return false
	}
	rows := m.collect(now)
	totals := summarizeReview(rows, old, now, manual)
	next := &reviewSnapshot{Rows: rows, History: []reviewTotals{totals}}
	if m.collectNames != nil {
		next.certificateNames = m.collectNames(now)
	}
	if m.collectHost != nil {
		next.host = m.collectHost(now)
	}
	var history []reviewTotals
	if old != nil {
		history = old.History
	} else if m.historyFile != "" {
		history = loadReviewHistory(m.historyFile)
	}
	next.History = append(next.History, history[:min(len(history), reviewLimit-1)]...)
	if m.historyFile != "" && saveReviewHistory(m.historyFile, next.History) != nil {
		next.SaveError = true
		clog.Warnf("Could not save Router self-check summary")
	}
	m.mu.Lock()
	m.last = next
	m.mu.Unlock()
	issueCounts := make(map[string]int)
	for _, row := range rows {
		if isIssue(row.Level) {
			issueCounts[row.Source+"/"+row.ID]++
		}
	}
	clog.Infof("Router self-check completed: total=%d issues=%d unknown=%d regressions=%d fixed=%d groups=%v", totals.Total, totals.Issues, totals.Unknown, totals.New, totals.Fixed, issueCounts)
	return true
}

// Only timestamps and totals are kept on disk, never hostnames or findings.
func loadReviewHistory(path string) []reviewTotals {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return nil
	}
	var history []reviewTotals
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &history) != nil || len(history) > reviewLimit {
		return nil
	}
	return history
}

func saveReviewHistory(path string, history []reviewTotals) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("invalid history path")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".review-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(history)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (h *Handler) DiagnosticsRecheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.ContentLength != 0 || r.URL.RawQuery != "" {
			http.Error(w, "Запрос не принимает параметры", 400)
			return
		}
		if h.reviews == nil {
			http.Error(w, "Самопроверка недоступна", 503)
			return
		}
		if !h.reviews.run(true) {
			w.Header().Set("Retry-After", "10")
			http.Error(w, "Дождитесь окончания проверки и повторите через 10 секунд.", 429)
			return
		}
		writeJSON(w, h.reviews.snapshot())
	}).ServeHTTP(w, r)
}
