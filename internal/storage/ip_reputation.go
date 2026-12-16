package storage

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAutoBanWindow = 2 * time.Minute
	defaultAutoBanHits   = 3
	autoBanDuration      = 24 * time.Hour
	reputationRetention  = 7 * 24 * time.Hour
	reputationLimit      = 10000
)

type SuspiciousIP struct {
	IP          string    `json:"ip"`
	Reason      string    `json:"reason"`
	Count       int       `json:"count"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	Banned      bool      `json:"banned"`
	BannedAt    time.Time `json:"bannedAt,omitempty"`
	BanUntil    time.Time `json:"banUntil,omitempty"`
	AutoBanned  bool      `json:"autoBanned,omitempty"`
	WindowStart time.Time `json:"windowStart,omitempty"`
	WindowCount int       `json:"windowCount,omitempty"`
}

// BanEvent is a copy of a state transition, without request data. Legacy
// records may have an unknown (zero) start time.
type BanEvent struct {
	IP       string    `json:"ip"`
	Kind     string    `json:"kind"`
	At       time.Time `json:"at"`
	Until    time.Time `json:"until,omitzero"`
	Hits     int       `json:"hits"`
	Reason   string    `json:"reason"`
	Imported bool      `json:"imported"`
}

type ipReputationData struct {
	Entries map[string]*SuspiciousIP `json:"entries"`
}
type IPReputationStore struct {
	mu            sync.RWMutex
	path          string
	entries       map[string]*SuspiciousIP
	nowFn         func() time.Time
	autoBanWindow time.Duration
	autoBanHits   int
	banSink       func(BanEvent)
	dirty         bool
	lastError     string
}

// Canonical keys prevent IPv4-mapped IPv6 aliases bypassing an existing ban.
func reputationIP(raw string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || a.Zone() != "" {
		return ""
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
		return ""
	}
	return a.String()
}

func ValidReputationIP(raw string) bool { return reputationIP(raw) != "" }

func NewIPReputationStore(path string) *IPReputationStore {
	return NewIPReputationStoreWithSink(path, nil)
}

// NewIPReputationStoreWithSink replays stored bans before applying expirations.
// The sink must handle replay on restart, never block, and never call back into
// the store. Live transitions are delivered in order under the store lock.
func NewIPReputationStoreWithSink(path string, sink func(BanEvent)) *IPReputationStore {
	s := &IPReputationStore{
		path: path, entries: map[string]*SuspiciousIP{}, nowFn: time.Now,
		autoBanWindow: envDurationSeconds("IP_AUTO_BAN_WINDOW_SEC", defaultAutoBanWindow),
		autoBanHits:   envInt("IP_AUTO_BAN_HITS", defaultAutoBanHits),
		banSink:       sink,
	}
	s.load()
	return s
}

func (s *IPReputationStore) load() {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		s.lastError = err.Error()
		return
	}
	var parsed ipReputationData
	if err = json.Unmarshal(data, &parsed); err != nil {
		s.lastError = err.Error()
		return
	}
	for key, e := range parsed.Entries {
		ip := reputationIP(key)
		if ip == "" || e == nil {
			s.dirty = true
			continue
		}
		e.IP = ip
		if e.AutoBanned && e.BanUntil.IsZero() && !e.BannedAt.IsZero() {
			e.BanUntil = e.BannedAt.Add(autoBanDuration)
			s.dirty = true
		}
		old := s.entries[ip]
		if old == nil || (e.Banned && !old.Banned) || (e.Banned && old.Banned && old.AutoBanned && !e.AutoBanned) || (e.Banned == old.Banned && e.AutoBanned == old.AutoBanned && e.LastSeen.After(old.LastSeen)) {
			s.entries[ip] = e
		}
		if ip != key {
			s.dirty = true
		}
	}
	if s.banSink != nil {
		for _, e := range s.entries {
			if e.Banned {
				s.reportBanLocked(e, true)
			}
		}
	}
	s.pruneLocked(s.nowFn())
	for len(s.entries) > reputationLimit && s.evictObservationLocked() {
	}
	if s.dirty {
		s.saveLocked()
	}
}

func (s *IPReputationStore) saveLocked() {
	data, err := json.Marshal(ipReputationData{Entries: s.entries})
	if err == nil {
		var f *os.File
		f, err = os.CreateTemp(filepath.Dir(s.path), ".ip-reputation-*.tmp")
		if err == nil {
			defer os.Remove(f.Name())
			if _, err = f.Write(data); err == nil {
				err = f.Sync()
			}
			closeErr := f.Close()
			if err == nil {
				err = closeErr
			}
			if err == nil {
				err = os.Rename(f.Name(), s.path)
			}
		}
	}
	if err != nil {
		s.lastError = err.Error()
		return
	}
	s.dirty = false
	s.lastError = ""
}

func (s *IPReputationStore) LastError() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastError
}

func (s *IPReputationStore) reportBanLocked(e *SuspiciousIP, imported bool) {
	if s.banSink == nil {
		return
	}
	event := BanEvent{
		IP: e.IP, Kind: "manual", At: e.BannedAt.UTC(), Until: e.BanUntil.UTC(),
		Hits: e.Count, Reason: "manual ban", Imported: imported,
	}
	if e.AutoBanned {
		event.Kind = "auto"
		switch e.Reason {
		case "unknown host", "suspicious path probe", "too many suspicious requests":
			event.Reason = e.Reason
		default:
			event.Reason = "other"
		}
	}
	s.banSink(event)
}

func expireBan(e *SuspiciousIP, now time.Time) bool {
	// A legacy automatic ban with neither timestamp expires immediately.
	if !e.Banned || (!e.AutoBanned && e.BanUntil.IsZero()) || now.Before(e.BanUntil) {
		return false
	}
	clearBan(e)
	return true
}

func clearBan(e *SuspiciousIP) {
	e.Banned = false
	e.AutoBanned = false
	e.BannedAt = time.Time{}
	e.BanUntil = time.Time{}
	e.WindowStart = time.Time{}
	e.WindowCount = 0
}

func (s *IPReputationStore) expireBanLocked(e *SuspiciousIP, now time.Time) {
	until := e.BanUntil
	if expireBan(e, now) {
		s.dirty = true
		if s.banSink != nil {
			s.banSink(BanEvent{IP: e.IP, Kind: "expired", At: until.UTC(), Hits: e.Count})
		}
	}
}

func (s *IPReputationStore) pruneLocked(now time.Time) {
	for ip, e := range s.entries {
		s.expireBanLocked(e, now)
		if !e.Banned && !now.Before(e.LastSeen.Add(reputationRetention)) {
			delete(s.entries, ip)
			s.dirty = true
		}
	}
}

// Never evict an active ban just to make space for new observations.
func (s *IPReputationStore) evictObservationLocked() bool {
	oldest := ""
	var seen time.Time
	for ip, e := range s.entries {
		if !e.Banned && (oldest == "" || e.LastSeen.Before(seen)) {
			oldest = ip
			seen = e.LastSeen
		}
	}
	if oldest == "" {
		return false
	}
	delete(s.entries, oldest)
	s.dirty = true
	return true
}

func (s *IPReputationStore) Cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.nowFn())
	if s.dirty {
		s.saveLocked()
	}
}

// Batch ordinary observations instead of rewriting the entire JSON on every probe.
func (s *IPReputationStore) StartMaintenance(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Cleanup()
			return
		case <-ticker.C:
			s.Cleanup()
		}
	}
}

func (s *IPReputationStore) MarkSuspicious(ip, reason string) (bool, time.Time) {
	decision := s.MarkSuspiciousWithDecision(ip, reason)
	return decision.Triggered, decision.Until
}

// BanDecision links one request to the transition it caused. A request
// racing with an earlier ban only sees Until, never that ban's trigger.
type BanDecision struct {
	Triggered             bool
	At, Until             time.Time
	WindowHits, WindowSec int
}

// MarkSuspiciousWithDecision snapshots the window while holding the same
// lock that applies the ban and emits BanEvent. No second lookup is needed.
func (s *IPReputationStore) MarkSuspiciousWithDecision(ip, reason string) BanDecision {
	ip = reputationIP(ip)
	if ip == "" {
		return BanDecision{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	entry := s.entries[ip]
	if entry == nil {
		if len(s.entries) >= reputationLimit {
			s.pruneLocked(now)
			if len(s.entries) >= reputationLimit && !s.evictObservationLocked() {
				return BanDecision{}
			}
		}
		entry = &SuspiciousIP{IP: ip, FirstSeen: now}
		s.entries[ip] = entry
	}
	s.expireBanLocked(entry, now)
	if entry.Banned {
		return BanDecision{Until: entry.BanUntil}
	}
	if entry.Count < 1000000000 {
		entry.Count++
	}
	entry.LastSeen = now
	if len(reason) > 256 {
		reason = reason[:256]
	}
	entry.Reason = reason
	if entry.WindowStart.IsZero() || !now.Before(entry.WindowStart.Add(s.autoBanWindow)) {
		entry.WindowStart = now
		entry.WindowCount = 1
	} else {
		entry.WindowCount++
	}
	s.dirty = true
	if entry.WindowCount >= s.autoBanHits {
		entry.Banned = true
		entry.AutoBanned = true
		entry.BannedAt = now
		entry.BanUntil = now.Add(autoBanDuration)
		s.saveLocked()
		s.reportBanLocked(entry, false)
		return BanDecision{Triggered: true, At: entry.BannedAt.UTC(), Until: entry.BanUntil,
			WindowHits: entry.WindowCount, WindowSec: int(s.autoBanWindow / time.Second)}
	}
	return BanDecision{}
}

func (s *IPReputationStore) Ban(ip string) bool {
	ip = reputationIP(ip)
	if ip == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	entry := s.entries[ip]
	if entry == nil {
		if len(s.entries) >= reputationLimit {
			s.pruneLocked(now)
			if len(s.entries) >= reputationLimit && !s.evictObservationLocked() {
				return false
			}
		}
		entry = &SuspiciousIP{IP: ip, Reason: "manual ban", FirstSeen: now, LastSeen: now}
		s.entries[ip] = entry
	}
	s.expireBanLocked(entry, now)
	if entry.Banned && !entry.AutoBanned {
		return false
	}
	entry.Banned = true
	entry.AutoBanned = false
	entry.BannedAt = now
	entry.BanUntil = time.Time{}
	s.dirty = true
	s.saveLocked()
	s.reportBanLocked(entry, false)
	return true
}

func (s *IPReputationStore) Unban(ip string) bool {
	ip = reputationIP(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[ip]
	if e == nil || !e.Banned {
		return false
	}
	now := s.nowFn()
	s.expireBanLocked(e, now)
	if !e.Banned {
		return false
	}
	clearBan(e)
	s.dirty = true
	s.saveLocked()
	if s.banSink != nil {
		s.banSink(BanEvent{IP: e.IP, Kind: "unban", At: now.UTC(), Hits: e.Count})
	}
	return true
}

func (s *IPReputationStore) Remove(ip string) bool {
	ip = reputationIP(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[ip]
	if e == nil {
		return false
	}
	s.expireBanLocked(e, s.nowFn())
	if e.Banned {
		return false
	}
	delete(s.entries, ip)
	s.dirty = true
	s.saveLocked()
	return true
}

func (s *IPReputationStore) IsBanned(ip string) bool {
	ip = reputationIP(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[ip]
	if e == nil {
		return false
	}
	s.expireBanLocked(e, s.nowFn())
	return e.Banned
}

func (s *IPReputationStore) List() []SuspiciousIP {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.nowFn())
	out := make([]SuspiciousIP, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Banned != out[j].Banned {
			return out[i].Banned
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}
func (s *IPReputationStore) AutoBannedList() []SuspiciousIP {
	out := []SuspiciousIP{}
	for _, e := range s.List() {
		if e.Banned && e.AutoBanned {
			out = append(out, e)
		}
	}
	return out
}
func envInt(key string, fallback int) int {
	v, err := strconv.Atoi(os.Getenv(key))
	if err != nil || v <= 0 || v > 1000000 {
		return fallback
	}
	return v
}
func envDurationSeconds(key string, fallback time.Duration) time.Duration {
	return time.Duration(envInt(key, int(fallback/time.Second))) * time.Second
}
