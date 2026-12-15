// Package inventory summarizes responses already passing through configured Router routes.
package inventory

import (
	"mime"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const retention = 24 * time.Hour

// Traffic belongs to one generation of a routing rule. Replacing the rule
// drops the previous observations even if old requests finish later.
type Traffic struct {
	mu      sync.Mutex
	entries [4]Observation
}

type Observation struct {
	IP        string    `json:"ip"`
	SeenAt    time.Time `json:"seenAt"`
	CheckedAt time.Time `json:"checkedAt,omitzero"`
	Checks    []Check   `json:"checks,omitempty"`
}

// Only the local socket and the time of a response are recorded. Review
// anonymous HTML homepages separately, at most once per minute per address.
func (t *Traffic) Observe(r *http.Request, response *http.Response, now time.Time) {
	if t == nil || r.TLS == nil || r.TLS.ServerName == "" {
		return
	}
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
	if !ok || addr == nil || !strings.EqualFold(host, r.TLS.ServerName) {
		return
	}
	ip := addr.AddrPort().Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return
	}
	key := ip.WithZone("").String()
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := &t.entries[0]
	for i := range t.entries {
		candidate := &t.entries[i]
		if candidate.IP == key {
			entry = candidate
			break
		}
		if candidate.SeenAt.Before(entry.SeenAt) {
			entry = candidate
		}
	}
	if entry.IP != key {
		*entry = Observation{IP: key}
	}
	if entry.SeenAt.Before(now) {
		entry.SeenAt = now
	}
	if now.Sub(entry.CheckedAt) < time.Minute || r.Method != http.MethodGet ||
		r.URL.EscapedPath() != "/" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
		response.StatusCode != http.StatusOK {
		return
	}
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (kind != "text/html" && kind != "application/xhtml+xml") {
		return
	}
	entry.CheckedAt = now
	entry.Checks = ReviewHTML(response.Header)
}

func (t *Traffic) Snapshot(now time.Time) []Observation {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var entries []Observation
	for _, entry := range t.entries {
		if entry.IP == "" || now.Sub(entry.SeenAt) >= retention {
			continue
		}
		if now.Sub(entry.CheckedAt) >= retention {
			entry.CheckedAt = time.Time{}
			entry.Checks = nil
		} else {
			entry.Checks = slices.Clone(entry.Checks)
		}
		entries = append(entries, entry)
	}
	return entries
}
