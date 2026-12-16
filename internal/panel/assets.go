package panel

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"time"

	"router/internal/inventory"
	"router/internal/reputation"
	"router/internal/storage"
)

type addressDetails struct {
	inventory.IPInfo
	Match *storage.IPMatch `json:"match,omitempty"`
	Lists []reputation.Hit `json:"lists,omitempty"`
}

func (h *Handler) SetLists(lists *reputation.Lists) { h.lists = lists }

func (h *Handler) SetIPDatabase(db *inventory.IPDB) {
	h.ipDB = db
}

// Read-only joins against local data, including IPs an administrator explicitly
// selected for comparison. No network lookups or raw event details.
func (h *Handler) addressBook(addresses []string) map[string]addressDetails {
	result := make(map[string]addressDetails)
	matches := h.ipStore.MatchAddresses(addresses)
	for _, raw := range addresses {
		a, err := netip.ParseAddr(raw)
		if err != nil || a.Zone() != "" {
			continue
		}
		key := a.Unmap().String()
		if _, ok := result[key]; ok {
			continue
		}
		entry := addressDetails{IPInfo: h.ipDB.Lookup(key)}
		if h.lists != nil && entry.Kind == "public" {
			entry.Lists = h.lists.Lookup(key)
		}
		if match, ok := matches[key]; ok {
			entry.Match = &match
		}
		result[key] = entry
	}
	return result
}

func (h *Handler) attachInventory(data map[string]any, addresses []string) {
	// GETs only read the most recent review. Package queries never run here.
	host := h.reviews.localHost(time.Now())
	if host != nil {
		addresses = append(addresses, host.Addresses...)
	}
	data["host"] = host
	data["addressBook"] = h.addressBook(addresses)
}

func (h *Handler) diagnosticSnapshot() map[string]any {
	data := h.diagnostics.snapshot()
	jobs, _ := data["jobs"].([]diagnosticJob)
	var addresses []string
	for _, job := range jobs {
		if job.Report == nil {
			continue
		}
		report := job.Report
		addresses = append(addresses, report.Addresses...)
		addresses = append(addresses, report.TestedAddresses...)
		for _, p := range report.Ports {
			addresses = append(addresses, p.IP)
		}
		for _, web := range report.Web {
			addresses = append(addresses, web.IP)
		}
	}
	h.attachInventory(data, addresses)
	return data
}

// DiagnosticAddresses checks IPs from an explicitly selected local report.
// No DNS lookup, connection to the address, or event-store mutation.
func (h *Handler) DiagnosticAddresses(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || r.URL.RawQuery != "" {
			http.Error(w, "Ожидается список IP в JSON", 400)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		d := json.NewDecoder(r.Body)
		var ips []string
		if d.Decode(&ips) != nil || d.Decode(new(any)) != io.EOF || len(ips) < 1 || len(ips) > 500 {
			http.Error(w, "От 1 до 500 адресов", 400)
			return
		}
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err != nil || a.Zone() != "" {
				http.Error(w, "В списке есть некорректный адрес", 400)
				return
			}
		}
		writeJSON(w, h.addressBook(ips))
	}).ServeHTTP(w, r)
}
