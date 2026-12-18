package panel

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"router/internal/diagnostics"
	"router/internal/history"
	"router/internal/inventory"
	"router/internal/storage"
)

type mapRoute struct {
	Host          string                  `json:"host"`
	Service       string                  `json:"service,omitempty"`
	State         string                  `json:"state"`
	Panel         bool                    `json:"panel,omitempty"`
	HealthAt      time.Time               `json:"healthAt,omitzero"`
	Transport     inventory.Check         `json:"transport"`
	ServiceChecks []inventory.Check       `json:"serviceChecks"`
	Observations  []inventory.Observation `json:"observations,omitempty"`
}

// Reduce the route to a host and an origin. URLs may contain private paths,
// query strings or non-standard port values. Never expose them in the map.
func inventoryHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return ip.Unmap().String()
	}
	ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(host), "."))
	if err != nil || len(ascii) > 253 || strings.ContainsAny(ascii, "/:@?#%") {
		return ""
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
	}
	return ascii
}

func serviceOrigin(target string) string {
	u, err := storage.ParseTarget(target)
	if err != nil {
		return ""
	}
	host := inventoryHost(u.Hostname())
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return ""
	}
	return u.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(int(n)))
}

func transportReview(service string) inventory.Check {
	c := inventory.Check{ID: "routes.transport", Scope: "Маршрут", Title: "Канал до сервиса",
		Verify: "Обновите карту после изменения маршрута. Проверьте адрес сервиса и его состояние."}
	target, err := storage.ParseTarget(service)
	switch {
	case service == "" || err != nil:
		c.Level, c.Evidence = "unknown", "Адрес сервиса не удалось разобрать."
		c.Fix = "Сверьте протокол, имя сервиса и порт в настройках маршрута."
	case target.Scheme == "https":
		c.Level, c.Evidence = "ok", "В маршруте задан HTTPS. Сертификат сервиса отдельно не проверялся."
	case target.Hostname() == "localhost" || net.ParseIP(target.Hostname()).IsLoopback():
		c.Level, c.Evidence = "ok", "Для HTTP указан локальный адрес "+service+"."
	default:
		c.Level, c.Evidence = "medium", "Указан HTTP без явного адреса loopback — "+service+". Состояние туннеля и DNS неизвестно."
		c.Fix = "Если сервис работает на этом компьютере, используйте адрес loopback. Для удалённого сервиса проверьте защищённый туннель или настройте HTTPS."
	}
	return c
}

// The interactive map never needs raw HTTP headers, redirects, or port results.
type mapHistory struct {
	State      string    `json:"state"`
	StartedAt  time.Time `json:"startedAt,omitzero"`
	FinishedAt time.Time `json:"finishedAt,omitzero"`
	Report     struct {
		Host      string           `json:"host"`
		Addresses []string         `json:"addresses"`
		Web       []mapCertificate `json:"web"`
	} `json:"report"`
}

type mapCertificate struct {
	URL         string                   `json:"url"`
	IP          string                   `json:"ip"`
	Certificate *diagnostics.Certificate `json:"certificate"`
}

func (d *Diagnostics) mapHistory() []mapHistory {
	result := []mapHistory{}
	if d == nil {
		return result
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, job := range d.jobs {
		if job.State != "done" || job.Report == nil || len(job.Report.Addresses) == 0 {
			continue
		}
		row := mapHistory{State: job.State, StartedAt: job.StartedAt}
		row.Report.Host = job.Report.Host
		row.Report.Addresses = job.Report.Addresses
		row.Report.Web = []mapCertificate{}
		for _, web := range job.Report.Web {
			if web.Certificate != nil {
				row.Report.Web = append(row.Report.Web, mapCertificate{URL: web.URL, IP: web.IP, Certificate: web.Certificate})
			}
		}
		result = append(result, row)
	}
	return result
}

// Keep live reports first, including their TLS evidence. SQLite can fill in
// missing names but cannot establish a relationship from an IP-only event.
func (h *Handler) mapReports(ctx context.Context, now time.Time) []mapHistory {
	jobs := h.diagnostics.mapHistory()
	if h.history == nil {
		return jobs
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	saved, err := h.history.LatestDomains(ctx, now)
	if err != nil {
		return jobs
	}
	seen := make(map[string]bool)
	for _, job := range jobs {
		if name := inventoryHost(job.Report.Host); name != "" && net.ParseIP(name) == nil {
			seen[name] = true
		}
	}
	for _, snapshot := range saved {
		if len(seen) >= history.DomainLimit {
			break
		}
		name := inventoryHost(snapshot.Domain)
		if !strings.Contains(name, ".") || net.ParseIP(name) != nil || seen[name] {
			continue
		}
		row := mapHistory{State: "done", FinishedAt: snapshot.FinishedAt}
		row.Report.Host = name
		row.Report.Addresses = snapshot.Addresses
		row.Report.Web = []mapCertificate{}
		jobs = append(jobs, row)
		seen[name] = true
	}
	return jobs
}

func (h *Handler) cachedCertificateNames(now time.Time) []inventory.CertificateName {
	var names []string
	for _, rule := range h.store.All() {
		raw := rule.Host
		if host, _, err := net.SplitHostPort(raw); err == nil {
			raw = host
		}
		if name := inventoryHost(raw); name != "" && net.ParseIP(name) == nil {
			names = append(names, name)
		}
	}
	return inventory.LocalCertificateNames("certs", names, now)
}

// Group known names by registrable domain with the local public suffix list.
// A removed route must stop contributing names immediately, even between reviews.
func (h *Handler) mapDomains(routes []mapRoute, jobs []mapHistory, now time.Time) (map[string]string, []inventory.CertificateName) {
	roots := make(map[string]string)
	add := func(name string) {
		if name == "" || net.ParseIP(name) != nil {
			return
		}
		if root, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(name, "*.")); err == nil {
			roots[name] = root
		}
	}
	available := map[string]bool{}
	for _, route := range routes {
		available[route.Host] = true
		add(route.Host)
	}
	for _, job := range jobs {
		add(inventoryHost(job.Report.Host))
	}
	names := []inventory.CertificateName{}
	if snap := h.reviews.snapshot(); snap != nil && len(snap.History) > 0 && now.Sub(snap.History[0].At) < 2*reviewInterval {
		for _, item := range snap.certificateNames {
			if available[item.Route] {
				add(item.Name)
				names = append(names, item)
			}
		}
	}
	return roots, names
}

// Site summaries contain counts only. Keep the map usable if history is
// offline or busy. Reuse at most one window across tabs and invalidate it
// immediately when the set of configured hosts changes.
type siteWindow struct {
	mu    sync.Mutex
	hosts []string
	at    time.Time
	rows  map[string]history.SiteActivity
}

func (h *Handler) attachActivity(ctx context.Context, data map[string]any, routes []mapRoute, now time.Time) {
	if h.history == nil || len(routes) == 0 {
		return
	}
	hosts := make([]string, 0, len(routes))
	for _, route := range routes {
		hosts = append(hosts, route.Host)
	}
	cache := &h.activity
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if age := now.Sub(cache.at); age >= 30*time.Second || age < 0 || !slices.Equal(cache.hosts, hosts) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		rows, err := h.history.SiteActivity(ctx, hosts, now)
		if err != nil {
			return
		}
		cache.at, cache.hosts, cache.rows = now, hosts, rows
	}
	data["activity"], data["activityAt"] = cache.rows, cache.at
}

// Share the same freshness and origin rules with the scheduled review.
// Rule snapshots share their backing array. Never edit it in place.
func serviceChecks(rule *storage.Rule, origin string, now time.Time) []inventory.Check {
	if origin == "" || rule.ServiceDown || rule.HealthError != "" || rule.HealthCheckedAt.IsZero() ||
		now.Sub(rule.HealthCheckedAt) > time.Minute || rule.HealthCheckedAt.After(now.Add(time.Minute)) {
		return nil
	}
	checks := slices.Clone(rule.ServiceHTML)
	for i := range checks {
		checks[i].Scope = origin
	}
	return checks
}

func (h *Handler) DiagnosticsMap(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if h.store == nil {
			http.Error(w, "Маршруты недоступны", http.StatusServiceUnavailable)
			return
		}
		now := time.Now().UTC()
		paused := h.store.IsMaintenanceMode()
		routes := []mapRoute{}
		skipped := 0
		for _, rule := range h.store.All() {
			name := rule.Host
			if host, _, err := net.SplitHostPort(name); err == nil {
				name = host
			}
			host := inventoryHost(name)
			if host == "" {
				skipped++
				continue
			}
			route := mapRoute{Host: host, Service: serviceOrigin(rule.Target), Panel: h.store.IsPanelTarget(rule.Target),
				Observations: rule.Traffic.Snapshot(now), HealthAt: rule.HealthCheckedAt}
			route.Transport = transportReview(route.Service)
			route.ServiceChecks = serviceChecks(rule, route.Service, now)
			switch {
			case (paused || rule.Maintenance) && !route.Panel:
				route.State = "paused"
			case rule.ServiceDown:
				route.State = "down"
			case rule.HealthCheckedAt.IsZero() || rule.HealthError != "":
				route.State = "pending"
			default:
				route.State = "online"
			}
			routes = append(routes, route)
		}
		jobs := h.mapReports(r.Context(), now)
		var addresses []string
		for _, route := range routes {
			addresses = append(addresses, route.Host)
			if u, err := storage.ParseTarget(route.Service); err == nil {
				addresses = append(addresses, u.Hostname())
			}
			for _, o := range route.Observations {
				addresses = append(addresses, o.IP)
			}
		}
		for _, job := range jobs {
			addresses = append(addresses, job.Report.Addresses...)
		}
		data := map[string]any{"checkedAt": now, "routes": routes, "skipped": skipped, "jobs": jobs}
		data["domainRoots"], data["certificateNames"] = h.mapDomains(routes, jobs, now)
		h.attachActivity(r.Context(), data, routes, now)
		h.attachInventory(data, addresses)
		writeJSON(w, data)
	}).ServeHTTP(w, r)
}
