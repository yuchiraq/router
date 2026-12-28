package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"time"

	"router/internal/reputation"
)

// Router only reads this root-owned, fixed-size-bounded local snapshot.
// HTTP requests cannot invoke system commands or cause connections to listed IPs.
const protectionPath = "/run/router-protection/status.json"

type protectionTool struct {
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	State      string    `json:"state"`
	Since      time.Time `json:"since,omitzero"`
	LogUpdated time.Time `json:"logUpdated,omitzero"`
	Restarts   *int      `json:"restarts,omitempty"`
	Enforced   *int      `json:"enforced,omitempty"`
	Incoming   string    `json:"incoming,omitempty"`
	Timer      string    `json:"timer,omitempty"`
}

type banWindow struct {
	Since time.Time `json:"since,omitzero"`
	Until time.Time `json:"until,omitzero"`
	Auto  bool      `json:"auto,omitempty"`
}

type jailBan struct {
	IP string `json:"ip"`
	banWindow
}

type jailStatus struct {
	Active      int       `json:"active"`
	Total       int       `json:"total"`
	Failed      int       `json:"failed"`
	TotalFailed int       `json:"totalFailed"`
	MaxRetry    *int      `json:"maxretry,omitempty"`
	FindTime    *int      `json:"findtime,omitempty"`
	BanTime     *int      `json:"bantime,omitempty"`
	Complete    bool      `json:"complete"`
	Bans        []jailBan `json:"bans,omitempty"`
}

type protectionSnapshot struct {
	TakenAt time.Time        `json:"takenAt,omitzero"`
	Tools   []protectionTool `json:"tools"`
	SSH     *jailStatus      `json:"ssh,omitempty"`
}

type portObservation struct {
	State string    `json:"state"`
	At    time.Time `json:"at"`
}

type protectionBan struct {
	Network addressDetails          `json:"network"`
	IP      string                  `json:"ip"`
	SSH     *banWindow              `json:"ssh,omitempty"`
	Web     *banWindow              `json:"web,omitempty"`
	Ports   map[int]portObservation `json:"ports,omitempty"`
}

type protectionView struct {
	Sources []reputation.Source `json:"sources"`
	hostHealth
	protectionSnapshot
	Source string           `json:"source"`
	Bans   []*protectionBan `json:"bans"`
}

func readProtection(path string, now time.Time) (protectionSnapshot, string) {
	var status protectionSnapshot
	f, err := os.Open(path)
	if err != nil {
		return status, "unavailable"
	}
	defer f.Close()
	const maxBytes = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(raw) > maxBytes || json.Unmarshal(raw, &status) != nil || status.TakenAt.IsZero() ||
		status.TakenAt.After(now.Add(time.Minute)) || len(status.Tools) > 64 {
		return protectionSnapshot{}, "unavailable"
	}
	if now.Sub(status.TakenAt) > 3*time.Minute {
		return protectionSnapshot{TakenAt: status.TakenAt}, "stale"
	}
	return status, "ok"
}

func protectionIP(raw string) string {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return ""
	}
	return ip.Unmap().String()
}

func (status protectionSnapshot) activeSSH(now time.Time) map[string]*banWindow {
	active := make(map[string]*banWindow)
	if jail := status.SSH; jail != nil {
		if jail.Active != len(jail.Bans) {
			jail.Complete = false
		}
		for _, b := range jail.Bans {
			ip := protectionIP(b.IP)
			if ip == "" || b.Since.After(now) || (!b.Until.IsZero() && !b.Until.After(now)) || active[ip] != nil {
				jail.Complete = false
				continue
			}
			active[ip] = &banWindow{Since: b.Since, Until: b.Until, Auto: true}
		}
	}

	return active
}

func (h *Handler) protectionView(path string, now time.Time) protectionView {
	status, source := readProtection(path, now)
	result := protectionView{protectionSnapshot: status, Source: source, Bans: []*protectionBan{}}
	byIP := make(map[string]*protectionBan)
	row := func(ip string) *protectionBan {
		if byIP[ip] == nil {
			byIP[ip] = &protectionBan{IP: ip, Ports: map[int]portObservation{}}
			result.Bans = append(result.Bans, byIP[ip])
		}
		return byIP[ip]
	}
	for ip, window := range status.activeSSH(now) {
		row(ip).SSH = window
	}
	if status.SSH != nil {
		status.SSH.Bans = nil
	}
	if h.ipStore != nil {
		for _, b := range h.ipStore.List() {
			if !b.Banned || (!b.BanUntil.IsZero() && !b.BanUntil.After(now)) {
				continue
			}
			if ip := protectionIP(b.IP); ip != "" {
				row(ip).Web = &banWindow{Since: b.BannedAt, Until: b.BanUntil, Auto: b.AutoBanned}
			}
		}
	}
	// GeoIP and reputation are in-process databases. The ban list never
	// schedules remote checks, DNS queries or a per-address HTTP request.
	result.Sources = h.lists.Status()
	for _, b := range result.Bans {
		b.Network.IPInfo = h.ipDB.Lookup(b.IP)
		if b.Network.Kind == "public" {
			b.Network.Lists = h.lists.Lookup(b.IP)
		}
	}
	// A DNS match, a request to our own server or a previous ban says nothing
	// about ports on the client. Only use the latest exact TCP result per port.
	if d := h.diagnostics; d != nil && len(byIP) > 0 {
		d.mu.Lock()
		jobs := append([]diagnosticJob(nil), d.jobs...)
		d.mu.Unlock()
		for _, job := range jobs {
			r := job.Report
			if job.State != "done" || r == nil || r.FinishedAt.IsZero() || r.FinishedAt.After(now) {
				continue
			}
			for _, p := range r.Ports {
				if p.Number != 80 && p.Number != 443 {
					continue
				}
				b := byIP[protectionIP(p.IP)]
				if b != nil && r.FinishedAt.After(b.Ports[p.Number].At) {
					b.Ports[p.Number] = portObservation{State: p.State, At: r.FinishedAt}
				}
			}
		}
	}
	latest := func(b *protectionBan) time.Time {
		var since time.Time
		if b.SSH != nil {
			since = b.SSH.Since
		}
		if b.Web != nil && b.Web.Since.After(since) {
			since = b.Web.Since
		}
		return since
	}
	sort.Slice(result.Bans, func(i, j int) bool {
		a, b := result.Bans[i], result.Bans[j]
		if latest(a).Equal(latest(b)) {
			return a.IP < b.IP
		}
		return latest(a).After(latest(b))
	})
	return result
}

func (h *Handler) DiagnosticsProtection(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		now := time.Now().UTC()
		v := h.protectionView(protectionPath, now)
		h.fillHostHealth(r.Context(), &v, now)
		json.NewEncoder(w).Encode(v)
	})(w, r)
}
