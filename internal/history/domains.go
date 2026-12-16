package history

import (
	"context"
	"time"
)

// DomainLimit caps the number of names from completed checks in the map.
const DomainLimit = 200

// DomainSnapshot contains the addresses of one completed report. The journal
// has no TLS details and records only when the report finished.
type DomainSnapshot struct {
	Domain     string
	FinishedAt time.Time
	Addresses  []string
}

// The partial index skips the much larger stream of unrelated ban events.
// Limit the number of names before joining the addresses. Limiting rows of
// the final query could cut off AAAA records from the last report.
const latestDomainsQuery = `
WITH observations AS NOT MATERIALIZED (
  SELECT domain, at_ns, ip FROM events INDEXED BY events_domain
  WHERE domain != '' AND ip != '' AND imported = 0 AND kind IN ('check', 'dns')
    AND at_ns BETWEEN ? AND ?
), recent AS (
  SELECT domain, MAX(at_ns) AS at_ns FROM observations
  GROUP BY domain ORDER BY at_ns DESC, domain LIMIT ?
)
SELECT DISTINCT domain, at_ns, ip
FROM recent JOIN observations USING (domain, at_ns)
ORDER BY at_ns DESC, domain, ip`

func (s *Store) LatestDomains(ctx context.Context, now time.Time) ([]DomainSnapshot, error) {
	if err := s.flush(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, latestDomainsQuery, now.Add(-retention).UnixNano(), now.UnixNano(), DomainLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []DomainSnapshot
	for rows.Next() {
		var name, ip string
		var ns int64
		if err := rows.Scan(&name, &ns, &ip); err != nil {
			return nil, err
		}
		if len(result) == 0 || result[len(result)-1].Domain != name {
			result = append(result, DomainSnapshot{Domain: name, FinishedAt: instant(ns)})
		}
		last := &result[len(result)-1]
		last.Addresses = append(last.Addresses, ip)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
