package proxy

import (
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/http/httputil"
	"router/internal/clog"
	"router/internal/history"
	"router/internal/notify"
	"router/internal/stats"
	"router/internal/storage"
	"strings"
	"time"
)

// Proxy is a reverse proxy that uses a RuleStore to determine the target.
type Proxy struct {
	store           *storage.RuleStore
	stats           *stats.Stats
	reputation      *storage.IPReputationStore
	notifier        *notify.TelegramNotifier
	maintenanceTmpl *template.Template
	visitSink       func(history.Visit)
}

// NewProxy creates a new Proxy.
func NewProxy(store *storage.RuleStore, stats *stats.Stats, reputation *storage.IPReputationStore, notifier *notify.TelegramNotifier) *Proxy {
	maintenanceTmpl := template.Must(template.ParseFiles("internal/panel/templates/maintenance.html"))
	return &Proxy{
		store:           store,
		stats:           stats,
		reputation:      reputation,
		notifier:        notifier,
		maintenanceTmpl: maintenanceTmpl,
	}
}

// ServeHTTP handles the proxying of requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	socketIP := remoteAddrIP(r.RemoteAddr)
	visit := history.Visit{
		At: time.Now().UTC(), IP: firstValidIP(socketIP), Domain: history.CanonicalHost(r.Host),
		Method: history.CleanMethod(r.Method), Path: history.CleanPath(r.URL.Path), Outcome: "served",
	}
	if p.visitSink != nil && visit.IP != "" {
		tracker := &visitWriter{ResponseWriter: w, visit: &visit, sink: p.visitSink}
		w = tracker
		defer tracker.send(0) // Cancelled before a final response was available.
	}
	if p.reputation != nil && p.reputation.IsBanned(socketIP) {
		visit.Outcome = "blocked"
		// GetRule updates LastAccess. A blocked request must never touch a route.
		visit.Known = p.store != nil && p.store.HostPolicy(r.Context(), r.Host) == nil
		clog.Warnf("[blocked-ip] %s %s host=%s remote=%s", visit.Method, visit.Path, visit.Domain, visit.IP)
		if p.notifier != nil {
			p.notifier.Notify("blocked_ip_hit", "blocked:"+visit.IP+":"+visit.Path, alert(visit, "blocked IP attempted request"))
		}
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	rule, ok := p.store.GetRule(r.Host)
	visit.Known = ok
	if !ok {
		visit.Outcome = "unknown"
	}
	panelRoute := ok && p.store.IsPanelTarget(rule.Target)
	if ok && ServeMaintenanceAsset(w, r) {
		return
	}
	if r.URL.Path == "/_router/maintenance/status" {
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		available := panelRoute || !p.store.IsMaintenanceMode() && !rule.Maintenance && !rule.ServiceDown && !rule.HealthCheckedAt.IsZero()
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]bool{"available": available})
		}
		return
	}
	if p.store.IsMaintenanceMode() && !panelRoute {
		if ok {
			visit.Outcome = "maintenance"
		}
		clog.Infof("[maintenance-global] %s %s host=%s", visit.Method, visit.Path, visit.Domain)
		p.serveMaintenance(w, r, false)
		return
	}

	if !ok {
		clog.Warnf("[no-rule] %s %s host=%s remote=%s", visit.Method, visit.Path, visit.Domain, r.RemoteAddr)
		p.markSuspicious(&visit, "unknown host")
		if p.notifier != nil {
			p.notifier.NotifyWithBanButton("unknown_host", "unknown-host:"+visit.IP+":"+visit.Domain, alert(visit, "unknown host"), visit.IP)
		}
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if p.reputation != nil && suspiciousPath(r.URL.Path) {
		visit.Outcome = "probe"
		autoBanned := p.markSuspicious(&visit, "suspicious path probe")
		if p.notifier != nil {
			p.notifier.NotifyWithBanButton("suspicious_probe", "probe:"+visit.IP+":"+visit.Path, alert(visit, "suspicious path probe"), visit.IP)
		}
		if autoBanned {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}

	if (rule.Maintenance || rule.ServiceDown) && !panelRoute {
		if visit.Outcome != "probe" {
			visit.Outcome = "maintenance"
		}
		clog.Infof("[maintenance-rule] %s %s host=%s", visit.Method, visit.Path, visit.Domain)
		p.serveMaintenance(w, r, !rule.Maintenance && rule.ServiceDown)
		return
	}

	// All public forwarding metadata is client-controlled until replaced here.
	for _, header := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "CF-IPCountry", "X-Country-Code", "X-Country"} {
		r.Header.Del(header)
	}
	// Add request to stats with the specific host
	p.stats.AddRequest(r.Host, stats.CountryFromRequest(r))

	targetURL, err := storage.ParseTarget(rule.Target)
	if err != nil {
		visit.Outcome = "failed"
		clog.Errorf("Error parsing target URL for host %s", visit.Domain)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	// Rewrite runs after hop-by-hop headers have been removed, including malicious
	// Connection nominations. This prevents clients removing our trusted metadata.
	proxy.Director = nil
	proxy.Rewrite = func(pr *httputil.ProxyRequest) {
		pr.SetURL(targetURL)
		pr.Out.Host = targetURL.Host
		if panelRoute || workServiceHost(pr.In.Host) {
			pr.Out.Host = pr.In.Host
		}
		pr.SetXForwarded()
		pr.Out.Header.Set("X-Real-IP", socketIP)
		pr.Out.Header.Del("CF-Connecting-IP")
		pr.Out.Header.Del("Forwarded")
	}
	proxy.ModifyResponse = func(response *http.Response) error {
		// Use the original request's server-side socket address, never forwarding headers.
		rule.Traffic.Observe(r, response, time.Now().UTC())
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if r.Context().Err() != nil {
			visit.Outcome = "cancelled"
			return
		}
		visit.Outcome = "failed"
		p.store.ReportServiceFailure(rule.Host, rule.Target)
		clog.Warnf("upstream unavailable host=%s", visit.Domain)
		p.serveMaintenance(w, r, true)
	}

	clog.Infof("[proxy-forward] %s %s host=%s remote=%s", visit.Method, visit.Path, visit.Domain, visit.IP)

	proxy.ServeHTTP(w, r)
}

func workServiceHost(host string) bool {
	return strings.EqualFold(host, "appworks.avayusstroi.by") || strings.EqualFold(host, "appworks.avayusstroi.by:443")
}

// WorkService trusts forwarding metadata only from this TLS-terminating proxy.
// Preserve the behavior of unrelated routes until they are migrated separately.
func setWorkServiceHeaders(r *http.Request, incomingHost, socketIP string) {
	if !workServiceHost(incomingHost) {
		return
	}
	r.Host = "appworks.avayusstroi.by"
	r.Header.Set("X-Forwarded-Host", r.Host)
	r.Header.Set("X-Forwarded-Proto", "http")
	if r.TLS != nil {
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	r.Header.Set("X-Forwarded-For", socketIP)
	r.Header.Set("X-Real-IP", socketIP)
	r.Header.Del("Forwarded")
	r.Header.Del("CF-Connecting-IP")
}

func (p *Proxy) serveMaintenance(w http.ResponseWriter, r *http.Request, automatic bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "15")
	w.Header().Set("X-Router-Maintenance", "1")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	htmlResponse := (r.Method == http.MethodGet || r.Method == http.MethodHead) && (strings.Contains(r.Header.Get("Accept"), "text/html") || r.Header.Get("Accept") == "")
	if htmlResponse {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method == http.MethodHead {
		return
	}
	if htmlResponse {
		if err := p.maintenanceTmpl.Execute(w, map[string]bool{"Automatic": automatic}); err != nil {
			clog.Errorf("maintenance page: %v", err)
		}
	} else {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "service_unavailable", "message": "Сервис временно недоступен"})
	}
}

func clientIP(r *http.Request) string {
	return remoteAddrIP(r.RemoteAddr)
}

func remoteAddrIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

func firstPublicIPFromXFF(xff string) string {
	parts := strings.Split(xff, ",")
	for _, part := range parts {
		ip := firstValidIP(part)
		if ip == "" {
			continue
		}
		if isPublicIP(ip) {
			return ip
		}
	}
	return ""
}

func firstValidIPFromXFF(xff string) string {
	parts := strings.Split(xff, ",")
	for _, part := range parts {
		if ip := firstValidIP(part); ip != "" {
			return ip
		}
	}
	return ""
}

func firstValidIP(value string) string {
	ip := strings.TrimSpace(value)
	if ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func isPublicIP(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalMulticast() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() || parsed.IsUnspecified() {
		return false
	}
	return true
}

func appendForwardedFor(existing, remoteIP string) string {
	if strings.TrimSpace(existing) == "" {
		return remoteIP
	}
	return existing + ", " + remoteIP
}

func suspiciousPath(path string) bool {
	path = strings.ToLower(path)
	for _, part := range strings.Split(path, "/") {
		if part == ".env" || strings.HasPrefix(part, ".env.") || part == ".git" || part == "wp-admin" || part == "wp-login.php" || part == "phpmyadmin" || part == "adminer.php" {
			return true
		}
	}
	return path == "/etc/passwd"
}
