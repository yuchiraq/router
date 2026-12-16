package storage

import "time"

// IPMatch contains only the observation summary. A manual ban can exist
// without suspicious requests, in which case Hits is zero and LastSeen absent.
type IPMatch struct {
	Hits       int       `json:"hits"`
	LastSeen   time.Time `json:"lastSeen,omitzero"`
	Banned     bool      `json:"banned"`
	AutoBanned bool      `json:"autoBanned"`
}

// MatchAddresses returns exact matches keyed by canonical IP. Evaluate
// expiry on a copy so viewing a report cannot change the reputation store.
func (s *IPReputationStore) MatchAddresses(addresses []string) map[string]IPMatch {
	matches := make(map[string]IPMatch)
	if s == nil || len(addresses) == 0 {
		return matches
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.entries) == 0 {
		return matches
	}
	now := s.nowFn()
	for _, raw := range addresses {
		ip := reputationIP(raw)
		stored := s.entries[ip]
		if ip == "" || stored == nil {
			continue
		}
		entry := *stored
		expireBan(&entry, now)
		if !entry.Banned && (entry.Count <= 0 || !now.Before(entry.LastSeen.Add(reputationRetention))) {
			continue
		}
		match := IPMatch{Banned: entry.Banned, AutoBanned: entry.Banned && entry.AutoBanned}
		if entry.Count > 0 {
			match.Hits = entry.Count
			match.LastSeen = entry.LastSeen.UTC()
		}
		matches[ip] = match
	}
	return matches
}
