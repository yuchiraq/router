// Package history keeps the admin activity timeline separate from live access
// decisions. No connection to a recorded address is made here.
package history

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"router/internal/clog"
	"router/internal/inventory"
	"router/internal/storage"

	"golang.org/x/net/idna"
	_ "modernc.org/sqlite"
)

const (
	Days      = 90
	Limit     = 50000
	retention = Days * 24 * time.Hour
)

type Event struct {
	IP       string    `json:"ip,omitempty"`
	Domain   string    `json:"domain,omitempty"`
	Kind     string    `json:"kind"`
	At       time.Time `json:"at,omitzero"`
	Until    time.Time `json:"until,omitzero"`
	Hits     int       `json:"hits,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Imported bool      `json:"imported,omitempty"`
}

type request struct {
	event   Event
	barrier chan struct{}
}

type Store struct {
	db         *sql.DB
	geo        *inventory.IPDB
	queue      chan request
	done       chan struct{}
	mu         sync.RWMutex
	closed     bool
	missed     atomic.Uint64
	visits     chan visitRequest
	visitsDone chan struct{}
	dropped    atomic.Uint64
}

const schema = `
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY,
 at_ns INTEGER NOT NULL,
 recorded_ns INTEGER NOT NULL,
 ip TEXT NOT NULL, domain TEXT NOT NULL,
 kind TEXT NOT NULL CHECK (kind IN ('auto','manual','unban','expired','check','dns','started')),
 until_ns INTEGER NOT NULL DEFAULT 0,
 hits INTEGER NOT NULL DEFAULT 0,
 reason TEXT NOT NULL DEFAULT '',
 imported INTEGER NOT NULL DEFAULT 0,
 country TEXT NOT NULL DEFAULT '', code TEXT NOT NULL DEFAULT '',
 org TEXT NOT NULL DEFAULT '', asn INTEGER NOT NULL DEFAULT 0,
 network TEXT NOT NULL DEFAULT '',
 UNIQUE(ip,kind,at_ns,domain)
);
CREATE INDEX IF NOT EXISTS events_time ON events(at_ns DESC,id DESC);
CREATE INDEX IF NOT EXISTS events_domain ON events(domain,at_ns DESC) WHERE domain != '';
-- These pins only affect history retention. The live reputation store
-- replays all current blocks after Open, including those added while offline.
CREATE TABLE IF NOT EXISTS active_bans (ip TEXT PRIMARY KEY, started_ns INTEGER NOT NULL);
DELETE FROM active_bans;
PRAGMA user_version=1;`

func Open(dir string, geo *inventory.IPDB) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("history needs a private directory")
	}
	path := filepath.Join(dir, "router.sqlite")
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		fi, err := os.Lstat(path + suffix)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !fi.Mode().IsRegular() || runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
			return nil, errors.New("history needs private regular files")
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(3000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err == nil {
		if version > 1 {
			err = errors.New("newer history schema")
		} else {
			_, err = db.Exec(schema + visitSchema)
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	// At startup a full list of 10,000 saved bans may immediately expire.
	s := &Store{db: db, geo: geo, queue: make(chan request, 22000), done: make(chan struct{}), visits: make(chan visitRequest, 8192), visitsDone: make(chan struct{})}
	if err = pruneVisits(db, time.Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.save(nil); err != nil {
		db.Close()
		return nil, err
	}
	go s.run()
	go s.visitLoop()
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
		close(s.visits)
	}
	s.mu.Unlock()
	<-s.done
	<-s.visitsDone
	return s.db.Close()
}

func (s *Store) Ban(b storage.BanEvent) {
	s.Record(Event{IP: b.IP, Kind: b.Kind, At: b.At, Until: b.Until, Hits: b.Hits, Reason: b.Reason, Imported: b.Imported})
}

// Record can run under the reputation lock. Never wait for disk or a reader.
func (s *Store) Record(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.queue <- request{event: e}:
	default:
		s.missed.Add(1)
	}
}

func (s *Store) run() {
	defer close(s.done)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	batch := make([]Event, 0, 256)
	for {
		batch = batch[:0]
		var barrier chan struct{}
		select {
		case <-ticker.C:
		case q, open := <-s.queue:
			if !open {
				return
			}
			for {
				if q.barrier != nil {
					barrier = q.barrier
					break
				}
				batch = append(batch, q.event)
				if len(batch) == cap(batch) || len(s.queue) == 0 {
					break
				}
				q = <-s.queue
			}
		}
		if len(batch) > 0 || barrier == nil {
			if err := s.save(batch); err != nil {
				s.missed.Add(uint64(len(batch)))
				clog.Errorf("Could not update local event history (%d events): %v", len(batch), err)
			}
		}
		if barrier != nil {
			close(barrier)
		}
	}
}

func nanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}
func instant(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// Import commits an explicitly selected report before confirming it in the UI.
// File data can never assert, clear, or extend a block.
func (s *Store) Import(events []Event) (int, error) {
	now := time.Now()
	for _, e := range events {
		ip, err := netip.ParseAddr(e.IP)
		if err != nil || ip.Zone() != "" || !e.Imported || (e.Kind != "dns" && e.Kind != "check") || !normalize(&e) || e.At.Before(now.Add(-retention)) || e.At.After(now.Add(time.Minute)) {
			return 0, errors.New("invalid history import")
		}
	}
	var inserted int
	err := s.write(events, &inserted)
	if err != nil {
		return 0, err
	}
	return inserted, nil
}

func normalize(e *Event) bool {
	switch e.Kind {
	case "check", "dns":
		if e.At.IsZero() || e.Kind == "dns" && e.Domain == "" {
			return false
		}
		e.Reason = ""
		e.Until = time.Time{}
		e.Hits = 0
		if e.Domain != "" {
			name, err := idna.Lookup.ToASCII(strings.TrimSuffix(e.Domain, "."))
			if err != nil || len(name) > 253 || !strings.Contains(name, ".") || strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
				return false
			}
			if _, err := netip.ParseAddr(name); err == nil {
				return false
			}
			e.Domain = name
		}
	case "manual", "auto", "unban", "expired":
		e.Domain = ""
		switch e.Reason {
		case "", "manual ban", "unknown host", "suspicious path probe", "too many suspicious requests":
		default:
			e.Reason = "other"
		}
	default:
		return false
	}
	return true
}

func (s *Store) save(batch []Event) error { return s.write(batch, nil) }

func (s *Store) write(batch []Event, inserted *int) error {
	now := time.Now()
	cutoff := now.Add(-retention).UnixNano()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(batch) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO events
   (at_ns,recorded_ns,ip,domain,kind,until_ns,hits,reason,imported,country,code,org,asn,network)
   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ip,kind,at_ns,domain) DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, e := range batch {
			if !normalize(&e) {
				continue
			}
			opening := e.Kind == "manual" || e.Kind == "auto"
			closing := e.Kind == "expired" || e.Kind == "unban"
			if !opening && !closing && !e.At.IsZero() && nanos(e.At) < cutoff {
				continue
			}
			ip, err := netip.ParseAddr(e.IP)
			if err != nil || ip.Zone() != "" {
				continue
			}
			e.IP = ip.Unmap().String()
			switch {
			case opening:
				_, err = tx.Exec("INSERT OR REPLACE INTO active_bans(ip,started_ns) VALUES (?,?)", e.IP, nanos(e.At))
			case closing:
				_, err = tx.Exec("DELETE FROM active_bans WHERE ip=?", e.IP)
			}
			if err != nil {
				return err
			}
			g := s.geo.Lookup(e.IP)
			res, err := stmt.Exec(nanos(e.At), now.UnixNano(), e.IP, e.Domain, e.Kind, nanos(e.Until), e.Hits, e.Reason, e.Imported, g.Country, g.CountryCode, g.Org, g.ASN, g.Kind)
			if err != nil {
				return err
			}
			if inserted != nil {
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				*inserted += int(n)
			}
		}
	}
	// The age and row limits apply to historical records. An active ban
	// remains on disk even when its original start predates the visible window.
	const unpinned = ` AND (kind NOT IN ('manual','auto') OR NOT EXISTS (
   SELECT 1 FROM active_bans WHERE ip=events.ip AND started_ns=events.at_ns))`
	if _, err = tx.Exec("DELETE FROM events WHERE at_ns>0 AND at_ns<?"+unpinned, cutoff); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM events WHERE at_ns=0 AND recorded_ns<?"+unpinned, cutoff); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY at_ns DESC,id DESC LIMIT -1 OFFSET ?)"+unpinned, Limit); err != nil {
		return err
	}
	return tx.Commit()
}

// Wait for already queued transitions before returning a snapshot. Later
// arrivals do not delay the barrier. A slow database must not delay a ban.
func (s *Store) flush(ctx context.Context) error {
	barrier := make(chan struct{})
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return sql.ErrConnDone
	}
	select {
	case s.queue <- request{barrier: barrier}:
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

type Snapshot struct {
	Events   []Event                     `json:"events"`
	Networks map[string]inventory.IPInfo `json:"networks"`
	Missed   uint64                      `json:"missed"`
}

func (s *Store) Read(ctx context.Context, now time.Time) (Snapshot, error) {
	data := Snapshot{Events: []Event{}, Networks: map[string]inventory.IPInfo{}}
	if err := s.flush(ctx); err != nil {
		return data, err
	}
	data.Missed = s.missed.Load()
	rows, err := s.db.QueryContext(ctx, `SELECT at_ns,ip,domain,kind,until_ns,hits,reason,imported,country,code,org,asn,network
  FROM events WHERE at_ns>=?1 OR (at_ns=0 AND recorded_ns>=?1) ORDER BY at_ns DESC,id DESC LIMIT ?`, now.Add(-retention).UnixNano(), Limit)
	if err != nil {
		return data, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		var g inventory.IPInfo
		var at, until int64
		if err = rows.Scan(&at, &e.IP, &e.Domain, &e.Kind, &until, &e.Hits, &e.Reason, &e.Imported, &g.Country, &g.CountryCode, &g.Org, &g.ASN, &g.Kind); err != nil {
			return data, err
		}
		e.At = instant(at)
		e.Until = instant(until)
		data.Events = append(data.Events, e)
		if _, ok := data.Networks[e.IP]; !ok && e.IP != "" {
			if g.Kind == "" || g.Kind == "public" && g.CountryCode == "" && g.Org == "" {
				g = s.geo.Lookup(e.IP)
			}
			data.Networks[e.IP] = g
		}
	}
	return data, rows.Err()
}
