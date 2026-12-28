package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"router/internal/clog"
	"router/internal/inventory"
	"router/internal/securitychanges"
	"router/internal/storage"
)

const (
	projectRegistry = "/etc/router/go-health.json"
	projectRoutes   = "/etc/router/go-routes.json"
	goHealthPath    = "/run/router-go-health/status.json"
	feedPath        = "/var/lib/router-go-health/feed.json"
	localAuditPath  = "/run/router-local-audit/status.json"
)

type goProject struct {
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Source string        `json:"source,omitempty"`
	Binary string        `json:"binary,omitempty"`
	Checks []healthCheck `json:"checks,omitempty"`
}
type goHealth struct {
	TakenAt  time.Time   `json:"takenAt"`
	Projects []goProject `json:"projects"`
	Error    string      `json:"error,omitempty"`
}
type healthCheck struct {
	Mode       string     `json:"mode"`
	State      string     `json:"state"`
	Error      string     `json:"error,omitempty"`
	GoVersion  string     `json:"goVersion,omitempty"`
	DBModified time.Time  `json:"dbModified,omitzero"`
	Findings   []advisory `json:"findings"`
}
type priority struct {
	KEV  bool     `json:"kev,omitempty"`
	EPSS *float64 `json:"epss,omitempty"`
}
type advisory struct {
	ID        string   `json:"id,omitempty"`
	Component string   `json:"component"`
	Version   string   `json:"version"`
	Fixed     string   `json:"fixed"`
	Package   string   `json:"package,omitempty"`
	Level     string   `json:"level,omitempty"`
	CVEs      []string `json:"cves"`
	Notices   []string `json:"notices,omitempty"`
	priority
}
type packageFeed struct {
	TakenAt  time.Time           `json:"takenAt"`
	Sources  map[string]bool     `json:"sources"`
	Packages []advisory          `json:"packages"`
	Skipped  int                 `json:"skipped"`
	Risk     map[string]priority `json:"risk,omitempty"`
}
type localFinding struct {
	ID        string `json:"id"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Advice    string `json:"advice"`
}
type toolReport struct {
	Tool      string         `json:"tool"`
	State     string         `json:"state"`
	UpdatedAt time.Time      `json:"updatedAt,omitzero"`
	Score     *int           `json:"score,omitempty"`
	Findings  []localFinding `json:"findings"`
	Truncated bool           `json:"truncated"`
}
type auditSnapshot struct {
	TakenAt time.Time             `json:"takenAt"`
	Reports []toolReport          `json:"reports"`
	Missing []string              `json:"missing"`
	Groups  securitychanges.Facts `json:"groups,omitempty"`
}
type hostHealth struct {
	Health             *goHealth                `json:"health,omitempty"`
	Audit              *auditSnapshot           `json:"audit,omitempty"`
	Feed               *packageFeed             `json:"feed,omitempty"`
	Changes            []securitychanges.Change `json:"changes"`
	ChangesUnavailable bool                     `json:"changesUnavailable,omitempty"`
}

func readLocalFile(path string, limit int64, dst any) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	return err == nil && int64(len(raw)) <= limit && json.Unmarshal(raw, dst) == nil
}

// Routes only select IDs from the local registry. Paths and commands cannot
// be supplied by HTTP clients, including an authenticated administrator.
func availableGoProjects() []goProject {
	var config goHealth
	if !readLocalFile(projectRegistry, 64<<10, &config) {
		return nil
	}
	return config.Projects
}

func resolvedGoProject(rule *storage.Rule, projects []goProject) string {
	id := rule.GoProject
	if id == "" {
		var routes map[string]string
		if !readLocalFile(projectRoutes, 64<<10, &routes) {
			return ""
		}
		id = routes[serviceOrigin(rule.Target)]
	}
	for _, p := range projects {
		if p.ID == id {
			return id
		}
	}
	return ""
}

func freshAt(at, now time.Time, age time.Duration) bool {
	return !at.IsZero() && !at.After(now.Add(time.Minute)) && now.Sub(at) <= age
}

func readHostHealth(now time.Time) hostHealth {
	var view hostHealth
	var health goHealth
	var feed packageFeed
	var audit auditSnapshot
	if readLocalFile(localAuditPath, 2<<20, &audit) && freshAt(audit.TakenAt, now, 5*time.Minute) {
		view.Audit = &audit
	}
	if readLocalFile(goHealthPath, 8<<20, &health) && freshAt(health.TakenAt, now, 30*time.Hour) {
		view.Health = &health
	}
	if readLocalFile(feedPath, 8<<20, &feed) && freshAt(feed.TakenAt, now, 36*time.Hour) {
		view.Feed = &feed
		prioritize(feed.Packages, feed.Risk)
	} else {
		feed.Risk = nil
	}
	if view.Health != nil {
		for _, p := range health.Projects {
			for _, check := range p.Checks {
				prioritize(check.Findings, feed.Risk)
			}
		}
	}
	feed.Risk = nil
	return view
}

func severity(a advisory) int {
	// A module-only match is not evidence of a reachable call.
	switch a.Level {
	case "reachable", "":
		return 3
	case "symbol":
		return 2
	case "package", "imported":
		return 1
	default:
		return 0
	}
}
func prioritize(rows []advisory, scores map[string]priority) {
	for i := range rows {
		a := &rows[i]
		a.priority = priority{}
		for _, id := range a.CVEs {
			s := scores[id]
			a.KEV = a.KEV || s.KEV
			if s.EPSS != nil && *s.EPSS >= 0 && *s.EPSS <= 1 && (a.EPSS == nil || *a.EPSS < *s.EPSS) {
				a.EPSS = s.EPSS
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if severity(a) != severity(b) {
			return severity(a) > severity(b)
		}
		if a.EPSS != nil && b.EPSS != nil {
			return *a.EPSS > *b.EPSS
		}
		return a.EPSS != nil
	})
}

func (h *Handler) fillHostHealth(ctx context.Context, v *protectionView, now time.Time) {
	v.hostHealth = readHostHealth(now)
	if v.Audit != nil {
		v.Audit.Groups = nil
	}
	if h.securityLog == nil {
		v.ChangesUnavailable = true
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var err error
	v.Changes, err = h.securityLog.Recent(ctx, 200)
	v.ChangesUnavailable = err != nil
}

type auditGroup struct {
	Domain string            `json:"domain"`
	Source string            `json:"source"`
	Checks []inventory.Check `json:"checks"`
}

func advisoryCheck(row advisory, scope string) inventory.Check {
	level := "info"
	if severity(row) >= 2 {
		level = "medium"
		if row.KEV || row.Level == "reachable" || row.EPSS != nil && *row.EPSS >= 0.1 {
			level = "high"
		}
	}
	evidence := []string{row.Version}
	if row.Level != "" {
		evidence = append(evidence, map[string]string{"reachable": "Вызов достижим", "symbol": "Символ в бинарнике", "imported": "Пакет импортирован", "module": "Совпадение модуля", "package": "Пакет в бинарнике"}[row.Level])
	}
	if row.KEV {
		evidence = append(evidence, "Бюллетень содержит CVE из CISA KEV")
	}
	if row.EPSS != nil {
		evidence = append(evidence, fmt.Sprintf("Макс. EPSS %.2f%%", *row.EPSS*100))
	}
	for _, ids := range [][]string{row.Notices, row.CVEs} {
		if len(ids) > 0 {
			evidence = append(evidence, strings.Join(ids[:min(len(ids), 15)], ", "))
		}
		if len(ids) > 15 {
			evidence = append(evidence, "Полный список в разделе «Защита сервера»")
		}
	}
	fix := "Проверьте доступность исправления у поставщика."
	if row.Fixed != "" {
		fix = "Исправленная версия из бюллетеня — " + row.Fixed + ". Проверьте обновление в тестовой среде."
	}
	return inventory.Check{ID: row.ID + "|" + row.Component, Scope: scope, Title: strings.TrimSpace(row.Component + " " + row.ID), Level: level,
		Evidence: strings.Join(evidence, " · "), Fix: fix, Verify: "Сверьте версию компонента и результат следующей проверки. Совпадение с бюллетенем требует проверки применимости."}
}

func (v hostHealth) mapGroups(rules []*storage.Rule) []auditGroup {
	var out []auditGroup
	if v.Audit != nil {
		for _, report := range v.Audit.Reports {
			if report.State != "ok" {
				continue
			}
			var checks []inventory.Check
			for _, a := range report.Findings {
				checks = append(checks, inventory.Check{ID: a.ID, Scope: a.Component, Level: a.Level, Title: a.Component + " · " + a.ID,
					Evidence: "Отчёт на сервере от " + report.UpdatedAt.Format(time.RFC3339), Fix: a.Advice, Verify: "Сверьте изменения с новым локальным отчётом."})
			}
			if len(checks) > 0 {
				out = append(out, auditGroup{"", report.Tool, checks})
			}
		}
	}
	if v.Feed != nil && v.Feed.Sources["ubuntu"] && len(v.Feed.Packages) > 0 {
		group := auditGroup{Source: "Ubuntu USN"}
		for _, a := range v.Feed.Packages {
			group.Checks = append(group.Checks, advisoryCheck(a, "Пакеты Ubuntu"))
		}
		out = append(out, group)
	}
	if v.Health != nil {
		domains := map[string][]string{}
		for _, rule := range rules {
			id := resolvedGoProject(rule, v.Health.Projects)
			if host := inventoryHost(rule.Host); id != "" && host != "" {
				domains[id] = append(domains[id], host)
			}
		}
		for _, project := range v.Health.Projects {
			var checks []inventory.Check
			for _, check := range project.Checks {
				scope := project.Name + " · " + map[string]string{"source": "исходники", "binary": "бинарник"}[check.Mode]
				if check.State != "ok" {
					checks = append(checks, inventory.Check{ID: "go.health." + project.ID + "." + check.Mode, Scope: scope, Level: "unknown", Title: "Проверка зависимостей недоступна", Evidence: check.Error, Fix: "Проверьте реестр проектов и локальный кэш.", Verify: "Дождитесь следующей проверки."})
					continue
				}
				for _, a := range check.Findings {
					checks = append(checks, advisoryCheck(a, scope))
				}
			}
			if len(checks) == 0 {
				continue
			}
			hosts := domains[project.ID]
			if len(hosts) == 0 {
				hosts = []string{""}
			}
			for _, host := range hosts {
				out = append(out, auditGroup{host, "govulncheck", checks})
			}
		}
	}
	return out
}

func (v hostHealth) record(ctx context.Context, log *securitychanges.Store) ([]securitychanges.Change, error) {
	var all []securitychanges.Change
	save := func(at time.Time, facts securitychanges.Facts) error {
		rows, err := log.Record(ctx, at, facts)
		if err == nil {
			all = append(all, rows...)
		}
		return err
	}
	if v.Audit != nil && len(v.Audit.Groups) > 0 {
		if err := save(v.Audit.TakenAt, v.Audit.Groups); err != nil {
			return all, err
		}
	}
	if v.Health != nil {
		facts := securitychanges.Facts{}
		for _, p := range v.Health.Projects {
			for _, check := range p.Checks {
				if check.State != "ok" {
					continue
				}
				items := map[string]string{}
				for _, a := range check.Findings {
					items[a.Component+" "+a.ID] = a.Version + " · " + a.Level
				}
				facts["go:"+p.ID+":"+check.Mode] = items
			}
		}
		if len(facts) > 0 {
			if err := save(v.Health.TakenAt, facts); err != nil {
				return all, err
			}
		}
	}
	if v.Feed != nil && v.Feed.Sources["ubuntu"] {
		packages := map[string]string{}
		for _, p := range v.Feed.Packages {
			packages[p.Component] = p.Version + " → " + p.Fixed
		}
		if err := save(v.Feed.TakenAt, securitychanges.Facts{"ubuntu": packages}); err != nil {
			return all, err
		}
	}
	return all, nil
}

func (h *Handler) StartSecurityLog(ctx context.Context, log *securitychanges.Store) {
	h.hostMonitoring = true
	h.securityLog = log
	if log == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			batch, cancel := context.WithTimeout(ctx, 10*time.Second)
			rows, err := readHostHealth(time.Now()).record(batch, log)
			cancel()
			if err != nil {
				clog.Warnf("Security history update failed: %v", err)
			}
			if len(rows) > 0 && h.notifier != nil {
				securitychanges.Notify(h.notifier, rows)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
