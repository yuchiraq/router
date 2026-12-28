package panel

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"router/internal/diagnostics"
	"router/internal/history"
	"router/internal/inventory"
	"router/internal/reputation"
)

type historyReport struct {
	Host      string    `json:"host"`
	Addresses []string  `json:"addresses"`
	Tested    []string  `json:"testedAddresses"`
	Finished  time.Time `json:"finishedAt"`
}

// Only the result's validated host and addresses can form a link. A URL,
// certificate name, request path or IP-only report cannot make a DNS edge.
func (m historyReport) project(imported bool, now time.Time) []history.Event {
	name := inventoryHost(m.Host)
	literal, err := netip.ParseAddr(name)
	if err == nil {
		name = ""
	} else if !strings.Contains(name, ".") {
		return nil
	}
	if m.Finished.After(now.Add(time.Minute)) || m.Finished.Before(now.Add(-history.Days*24*time.Hour)) ||
		len(m.Addresses) == 0 || len(m.Addresses) > 512 || len(m.Tested) > len(m.Addresses) {
		return nil
	}
	tested := make(map[netip.Addr]bool)
	for _, raw := range m.Tested {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" {
			return nil
		}
		tested[ip.Unmap()] = true
	}
	var events []history.Event
	seen := make(map[netip.Addr]bool)
	for _, raw := range m.Addresses {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
			return nil
		}
		ip = ip.Unmap()
		if literal.IsValid() && literal.Unmap() != ip {
			return nil
		}
		if seen[ip] {
			continue
		}
		seen[ip] = true
		kind := "dns"
		if tested[ip] || literal.IsValid() {
			kind = "check"
		}
		delete(tested, ip)
		events = append(events, history.Event{Kind: kind, At: m.Finished.UTC(), IP: ip.String(), Domain: name, Imported: imported})
	}
	if len(tested) != 0 {
		return nil
	}
	return events
}

func (h *Handler) SetHistory(s *history.Store) {
	h.history = s
	if h.diagnostics == nil {
		return
	}
	h.diagnostics.onReport = nil
	if s == nil {
		return
	}
	h.diagnostics.onReport = func(r *diagnostics.Report) {
		report := historyReport{r.Host, r.Addresses, r.TestedAddresses, r.FinishedAt}
		for _, e := range report.project(false, time.Now()) {
			s.Record(e)
		}
	}
}

type currentIP struct {
	SSH    *banWindow `json:"ssh,omitempty"`
	Hits   int        `json:"hits"`
	First  time.Time  `json:"first,omitzero"`
	Last   time.Time  `json:"last,omitzero"`
	Banned bool       `json:"banned"`
	Auto   bool       `json:"auto,omitempty"`
	Since  time.Time  `json:"since,omitzero"`
	Until  time.Time  `json:"until,omitzero"`
}

func (h *Handler) DiagnosticsHistory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			h.importHistory(w, r)
			return
		case http.MethodGet:
		default:
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		days := historyDays(r)
		if days == 0 {
			http.Error(w, "Некорректный период", 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		now := time.Now().UTC()
		current := map[string]currentIP{}
		if h.ipStore != nil {
			for _, ip := range h.ipStore.List() {
				row := currentIP{Hits: ip.Count, Banned: ip.Banned, Auto: ip.AutoBanned, Since: ip.BannedAt, Until: ip.BanUntil}
				if row.Hits > 0 {
					row.First = ip.FirstSeen
					row.Last = ip.LastSeen
				}
				if row.Hits > 0 || row.Banned {
					current[ip.IP] = row
				}
			}
		}
		if h.hostMonitoring {
			status, _ := readProtection(protectionPath, now)
			for ip, window := range status.activeSSH(now) {
				row := current[ip]
				row.SSH = window
				current[ip] = row
			}
		}
		var snapshot history.Snapshot
		unavailable := h.history == nil
		if !unavailable {
			var err error
			snapshot, err = h.history.Read(ctx, now)
			unavailable = err != nil
		}
		if unavailable {
			snapshot = history.Snapshot{Events: []history.Event{}, Networks: map[string]inventory.IPInfo{}}
		}
		traffic := map[string]*history.Traffic{}
		var dropped uint64
		trafficUnavailable := unavailable
		if !unavailable {
			var err error
			traffic, dropped, err = h.history.Traffic(ctx, now.Add(-time.Duration(days)*24*time.Hour))
			if err != nil {
				trafficUnavailable = true
				traffic = map[string]*history.Traffic{}
			}
		}
		for ip := range traffic {
			if _, known := snapshot.Networks[ip]; !known {
				snapshot.Networks[ip] = h.ipDB.Lookup(ip)
			}
		}
		for ip := range current {
			if _, known := snapshot.Networks[ip]; !known {
				snapshot.Networks[ip] = h.ipDB.Lookup(ip)
			}
		}
		var sources []reputation.Source
		listings := make(map[string][]reputation.Hit)
		if h.lists != nil {
			sources = h.lists.Status()
			for ip, net := range snapshot.Networks {
				if net.Kind != "public" {
					continue
				}
				if found := h.lists.Lookup(ip); len(found) > 0 {
					listings[ip] = found
				}
			}
		}
		roots := map[string]string{}
		for _, e := range snapshot.Events {
			if e.Domain == "" || roots[e.Domain] != "" {
				continue
			}
			root, err := publicsuffix.EffectiveTLDPlusOne(e.Domain)
			if err != nil {
				root = e.Domain
			}
			roots[e.Domain] = root
		}
		writeJSON(w, map[string]any{"now": now, "current": current, "events": snapshot.Events,
			"networks": snapshot.Networks, "roots": roots, "missed": snapshot.Missed, "unavailable": unavailable,
			"sources": sources, "listings": listings,
			"traffic": traffic, "trafficDays": days, "trafficUnavailable": trafficUnavailable, "dropped": dropped,
			"days": history.Days, "limit": history.Limit})
	}).ServeHTTP(w, r)
}

func (h *Handler) importHistory(w http.ResponseWriter, r *http.Request) {
	if h.history == nil {
		http.Error(w, "История недоступна", 503)
		return
	}
	if content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); content != "application/json" {
		http.Error(w, "Ожидается JSON", 415)
		return
	}
	var report historyReport
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&report) != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Проверьте формат отчёта Router", 400)
		return
	}
	events := report.project(true, time.Now())
	if len(events) == 0 {
		http.Error(w, "Нужен завершённый отчёт Router за последние 90 дней", 400)
		return
	}
	inserted, err := h.history.Import(events)
	if err != nil {
		http.Error(w, "Не удалось сохранить отчёт", 503)
		return
	}
	writeJSON(w, map[string]int{"addresses": inserted})
}
