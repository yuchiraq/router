package panel

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"router/internal/diagnostics"
	"router/internal/inventory"
	"router/internal/storage"
)

type mapRoute struct {
	Host         string                  `json:"host"`
	Service      string                  `json:"service,omitempty"`
	State        string                  `json:"state"`
	Panel        bool                    `json:"panel,omitempty"`
	HealthAt     time.Time               `json:"healthAt,omitzero"`
	Transport    inventory.Check         `json:"transport"`
	Observations []inventory.Observation `json:"observations,omitempty"`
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
	State     string    `json:"state"`
	StartedAt time.Time `json:"startedAt"`
	Report    struct {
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
		jobs := h.diagnostics.mapHistory()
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
		h.attachInventory(data, addresses)
		writeJSON(w, data)
	}).ServeHTTP(w, r)
}
