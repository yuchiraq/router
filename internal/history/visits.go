package history

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"router/internal/clog"
)

// Visit is a projection of an incoming HTTP request. Domain is the observed
// Host, not a DNS answer. Known identifies a matching Router rule.
type Visit struct {
	IP         string    `json:"ip"`
	At         time.Time `json:"at"`
	Domain     string    `json:"domain"`
	Known      bool      `json:"known"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	Outcome    string    `json:"outcome"`
	BanAt      time.Time `json:"banAt,omitzero"`
	WindowHits int       `json:"windowHits,omitempty"`
	WindowSec  int       `json:"windowSec,omitempty"`
	Imported   bool      `json:"imported,omitempty"`
	source     []byte
}

const (
	VisitLimit   = 300000
	TriggerLimit = 50000
	VisitPage    = 30
)

const visitSchema = `
CREATE TABLE IF NOT EXISTS visits (
 id INTEGER PRIMARY KEY,
 at_ns INTEGER NOT NULL, ip TEXT NOT NULL, domain TEXT NOT NULL, known INTEGER NOT NULL,
 method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, outcome TEXT NOT NULL,
 ban_at_ns INTEGER NOT NULL, window_hits INTEGER NOT NULL, window_sec INTEGER NOT NULL,
 source BLOB
);
CREATE UNIQUE INDEX IF NOT EXISTS visits_source ON visits(source) WHERE source IS NOT NULL;
CREATE INDEX IF NOT EXISTS visits_ip ON visits(ip,at_ns DESC,id DESC);
CREATE INDEX IF NOT EXISTS visits_site ON visits(domain,at_ns) WHERE known=1 AND source IS NULL;
CREATE INDEX IF NOT EXISTS visits_recent ON visits(at_ns DESC,id DESC) WHERE ban_at_ns = 0;
CREATE INDEX IF NOT EXISTS visits_triggers ON visits(at_ns DESC,id DESC) WHERE ban_at_ns != 0;
`

type visitRequest struct {
	v       Visit
	barrier chan struct{}
}

// RecordVisit has its own queue so bursts of incoming traffic cannot displace
// the ban journal. Reserve headroom for the exact requests that caused bans.
func (s *Store) RecordVisit(v Visit) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	if len(s.visits) > cap(s.visits)-256 && v.BanAt.IsZero() {
		s.dropped.Add(1)
		return
	}
	select {
	case s.visits <- visitRequest{v: v}:
	default:
		s.dropped.Add(1)
	}
}

func (s *Store) visitLoop() {
	defer close(s.visitsDone)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	batch := make([]Visit, 0, 256)
	nextPrune := time.Now().Add(time.Hour)
	pending := 0
	commit := func() {
		if len(batch) > 0 {
			n, err := writeVisits(s.db, batch)
			if err != nil {
				s.dropped.Add(uint64(len(batch)))
				clog.Errorf("Could not save %d incoming request records", len(batch))
			}
			pending += n
			clear(batch)
			batch = batch[:0]
		}
		if pending >= 1024 || time.Now().After(nextPrune) {
			if err := pruneVisits(s.db, time.Now()); err != nil {
				clog.Errorf("Could not prune incoming request history")
			}
			pending = 0
			nextPrune = time.Now().Add(time.Hour)
		}
	}
	for {
		select {
		case q, ok := <-s.visits:
			if !ok {
				commit()
				return
			}
			if q.barrier != nil {
				commit()
				close(q.barrier)
				continue
			}
			batch = append(batch, q.v)
			if len(batch) == cap(batch) || !q.v.BanAt.IsZero() {
				commit()
			}
		case <-tick.C:
			commit()
		}
	}
}

func pruneVisits(db *sql.DB, now time.Time) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, rule := range []struct {
		predicate string
		limit     int
	}{{"ban_at_ns = 0", VisitLimit}, {"ban_at_ns != 0", TriggerLimit}} {
		if _, err = tx.Exec("DELETE FROM visits WHERE "+rule.predicate+" AND at_ns<?", now.Add(-retention).UnixNano()); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM visits WHERE id IN (SELECT id FROM visits WHERE "+rule.predicate+" ORDER BY at_ns DESC,id DESC LIMIT -1 OFFSET ?)", rule.limit); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func canonicalIP(raw string) string {
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return ""
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return ""
	}
	return a.String()
}

func writeVisits(db *sql.DB, batch []Visit) (int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO visits
 (at_ns,ip,domain,known,method,path,status,outcome,ban_at_ns,window_hits,window_sec,source)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source) WHERE source IS NOT NULL DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	now := time.Now()
	count := 0
	for _, v := range batch {
		v.IP = canonicalIP(v.IP)
		if v.IP == "" || v.At.Before(now.Add(-retention)) || v.At.After(now.Add(time.Minute)) {
			continue
		}
		switch v.Outcome {
		case "served", "probe", "unknown", "blocked", "failed", "cancelled", "maintenance":
		default:
			continue
		}
		v.Domain = CanonicalHost(v.Domain)
		if v.Domain == "" || v.Outcome == "unknown" {
			v.Known = false
		}
		if v.Status < 100 || v.Status > 599 || v.Imported {
			v.Status = 0
		}
		if v.Imported || (v.Outcome != "probe" && v.Outcome != "unknown") {
			v.BanAt = time.Time{}
		}
		if v.BanAt.IsZero() {
			v.WindowHits = 0
			v.WindowSec = 0
		}
		if v.Imported && len(v.source) == 0 {
			continue
		}
		result, err := stmt.Exec(nanos(v.At), v.IP, v.Domain, v.Known, CleanMethod(v.Method), CleanPath(v.Path), v.Status, v.Outcome, nanos(v.BanAt), v.WindowHits, v.WindowSec, v.source)
		if err != nil {
			return 0, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		count += int(n)
	}
	return count, tx.Commit()
}

func (s *Store) flushVisits(ctx context.Context) error {
	barrier := make(chan struct{})
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return sql.ErrConnDone
	}
	select {
	case s.visits <- visitRequest{barrier: barrier}:
		s.mu.RUnlock()
	case <-ctx.Done():
		s.mu.RUnlock()
		return ctx.Err()
	}
	select {
	case <-barrier:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type Traffic struct {
	Last       time.Time `json:"last"`
	Count      int       `json:"count"`
	Suspicious int       `json:"suspicious,omitempty"`
	Blocked    int       `json:"blocked,omitempty"`
	Triggers   int       `json:"triggers,omitempty"`
	Targets    []string  `json:"targets,omitempty"`
}

// Only configured sites are searchable as our domains. Preserve the observed
// untrusted Host for the individual IP's detail, never as a public DNS link.
func (s *Store) Traffic(ctx context.Context, since time.Time) (map[string]*Traffic, uint64, error) {
	if err := s.flushVisits(ctx); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ip, CASE WHEN known=1 THEN domain ELSE '' END AS target,
  MAX(at_ns), COUNT(*), SUM(outcome IN ('unknown','probe')), SUM(outcome='blocked'), SUM(ban_at_ns!=0)
  FROM visits WHERE at_ns>=? GROUP BY ip,target ORDER BY MAX(at_ns) DESC`, nanos(since))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	result := make(map[string]*Traffic)
	for rows.Next() {
		var ip, target string
		var last int64
		var n, flags, blocked, triggers int
		if err := rows.Scan(&ip, &target, &last, &n, &flags, &blocked, &triggers); err != nil {
			return nil, 0, err
		}
		t := result[ip]
		if t == nil {
			t = &Traffic{Last: instant(last)}
			result[ip] = t
		}
		t.Count += n
		t.Suspicious += flags
		t.Blocked += blocked
		t.Triggers += triggers
		if target != "" {
			t.Targets = append(t.Targets, target)
		}
	}
	return result, s.dropped.Load(), rows.Err()
}

type VisitFilter struct {
	IP     string
	Days   int
	Offset int
	Domain *string
	Known  *bool
	Filter string
}
type Target struct {
	Domain string `json:"domain"`
	Known  bool   `json:"known"`
	Traffic
}
type VisitPageData struct {
	IP      string        `json:"ip"`
	Days    int           `json:"days"`
	Offset  int           `json:"offset"`
	Total   int           `json:"total"`
	Limit   int           `json:"limit"`
	Domains []Target      `json:"domains"`
	Visits  []Visit       `json:"visits"`
	Signals []VisitSignal `json:"signals"`
	Bans    []Event       `json:"bans"`
	Missed  uint64        `json:"missed"`
}

var ErrVisitFilter = errors.New("invalid request history filter")

func (s *Store) Visits(ctx context.Context, q VisitFilter, now time.Time) (VisitPageData, error) {
	ip := canonicalIP(q.IP)
	out := VisitPageData{IP: ip, Days: q.Days, Offset: q.Offset, Limit: VisitPage, Domains: []Target{}, Visits: []Visit{}, Bans: []Event{}}
	if ip == "" || q.Days < 1 || q.Days > Days || q.Offset < 0 || q.Offset > VisitLimit+TriggerLimit+1024 {
		return out, ErrVisitFilter
	}
	cutoff := now.Add(-time.Duration(q.Days) * 24 * time.Hour).UnixNano()
	where := " WHERE ip=? AND at_ns>=?"
	args := []any{ip, cutoff}
	if q.Domain != nil {
		name := CanonicalHost(*q.Domain)
		if name == "" && *q.Domain != "" {
			return out, ErrVisitFilter
		}
		where += " AND domain=?"
		args = append(args, name)
	}
	if q.Known != nil {
		where += " AND known=?"
		args = append(args, *q.Known)
	}
	switch q.Filter {
	case "", "all":
	case "suspicious":
		where += " AND outcome IN ('probe','unknown')"
	case "trigger":
		where += " AND ban_at_ns!=0"
	case "blocked":
		where += " AND outcome='blocked'"
	default:
		return out, ErrVisitFilter
	}
	if err := s.flushVisits(ctx); err != nil {
		return out, err
	}
	if err := s.flush(ctx); err != nil {
		return out, err
	}
	out.Missed = s.dropped.Load()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// The navigation remains stable as the operator filters and pages.
	rows, err := tx.QueryContext(ctx, `SELECT domain,known,MAX(at_ns),COUNT(*),
 SUM(outcome IN ('unknown','probe')),SUM(outcome='blocked'),SUM(ban_at_ns!=0)
 FROM visits WHERE ip=? AND at_ns>=? GROUP BY known,domain
 ORDER BY known DESC,COUNT(*) DESC, MAX(at_ns) DESC,domain LIMIT 1000`, ip, cutoff)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var d Target
		var last int64
		if err := rows.Scan(&d.Domain, &d.Known, &last, &d.Count, &d.Suspicious, &d.Blocked, &d.Triggers); err != nil {
			return out, err
		}
		d.Last = instant(last)
		out.Domains = append(out.Domains, d)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM visits"+where, args...).Scan(&out.Total); err != nil {
		return out, err
	}
	out.Signals = []VisitSignal{}
	if out.Total > 0 && (q.Known == nil || *q.Known) {
		out.Signals, err = visitSignals(ctx, tx, where, args)
		if err != nil {
			return out, err
		}
	}
	rows, err = tx.QueryContext(ctx, `SELECT at_ns,domain,known,method,path,status,outcome,ban_at_ns,
  window_hits,window_sec,source IS NOT NULL FROM visits`+where+" ORDER BY at_ns DESC,id DESC LIMIT ? OFFSET ?", append(args, VisitPage, q.Offset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		v := Visit{IP: ip}
		var at, ban int64
		if err := rows.Scan(&at, &v.Domain, &v.Known, &v.Method, &v.Path, &v.Status, &v.Outcome, &ban, &v.WindowHits, &v.WindowSec, &v.Imported); err != nil {
			return out, err
		}
		v.At = instant(at)
		v.BanAt = instant(ban)
		out.Visits = append(out.Visits, v)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT kind,at_ns,until_ns,hits,reason,imported FROM events
  WHERE ip=? AND kind IN ('manual','auto','expired','unban')
  AND (at_ns>=? OR EXISTS(SELECT 1 FROM active_bans a WHERE a.ip=events.ip AND a.started_ns=events.at_ns))
  ORDER BY at_ns DESC,id DESC LIMIT 100`, ip, cutoff)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		e := Event{IP: ip}
		var at, until int64
		if err := rows.Scan(&e.Kind, &at, &until, &e.Hits, &e.Reason, &e.Imported); err != nil {
			return out, err
		}
		e.At = instant(at)
		e.Until = instant(until)
		out.Bans = append(out.Bans, e)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}
