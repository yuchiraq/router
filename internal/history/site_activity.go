package history

import (
	"context"
	"strings"
	"time"
)

// SiteActivity covers direct visits to one configured host over the past day.
// Signal counts are subsets of Count. FirstIndex only applies to IP pages.
type SiteActivity struct {
	Count        int           `json:"count"`
	ClientErrors int           `json:"clientErrors"`
	ServerErrors int           `json:"serverErrors"`
	Blocked      int           `json:"blocked"`
	Suspicious   int           `json:"suspicious"`
	Triggers     int           `json:"triggers"`
	Last         time.Time     `json:"last,omitzero"`
	Signals      []VisitSignal `json:"signals"`
}

// The visits_site partial index bounds each lookup by exact host and time.
// Keep ordinary requests in a separate bucket so that a single read supplies
// both totals and signals without returning addresses or paths to the panel.
func siteActivityQuery(n int) string {
	return `SELECT domain, CASE WHEN ` + signalCandidate + ` THEN ` + signalKind + ` ELSE '' END AS kind,
 ` + signalStats + ` FROM visits
 WHERE known=1 AND source IS NULL AND at_ns BETWEEN ? AND ?
 AND domain IN (?` + strings.Repeat(",?", n-1) + `)
 GROUP BY domain,kind ORDER BY domain,COUNT(*) DESC,MAX(at_ns) DESC,kind`
}

// SiteActivity returns an explicit zero for each valid host with no visits.
// Imported journal entries can overlap actual requests and are excluded.
func (s *Store) SiteActivity(ctx context.Context, domains []string, now time.Time) (map[string]SiteActivity, error) {
	result := make(map[string]SiteActivity)
	args := []any{now.Add(-24 * time.Hour).UnixNano(), now.UnixNano()}
	for _, raw := range domains {
		name := CanonicalHost(raw)
		if _, seen := result[name]; name == "" || seen {
			continue
		}
		result[name] = SiteActivity{Signals: []VisitSignal{}}
		args = append(args, name)
	}
	if len(result) == 0 {
		return result, nil
	}
	if err := s.flushVisits(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, siteActivityQuery(len(result)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var domain string
		var sig VisitSignal
		var last int64
		if err := rows.Scan(&domain, &sig.Kind, &sig.Count, &sig.ClientErrors, &sig.ServerErrors,
			&sig.Blocked, &sig.Suspicious, &sig.Triggers, &last); err != nil {
			return nil, err
		}
		sig.Last = instant(last)
		a := result[domain]
		a.Count += sig.Count
		a.ClientErrors += sig.ClientErrors
		a.ServerErrors += sig.ServerErrors
		a.Blocked += sig.Blocked
		a.Suspicious += sig.Suspicious
		a.Triggers += sig.Triggers
		if a.Last.Before(sig.Last) {
			a.Last = sig.Last
		}
		if sig.Kind != "" {
			a.Signals = append(a.Signals, sig)
		}
		result[domain] = a
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
