// Package securitychanges records differences between local security snapshots.
// It neither probes endpoints nor executes tools. Callers must supply safe labels,
// versions or digests, never full configurations, command lines or credentials.
package securitychanges

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// Facts maps group names to stable item keys and non-sensitive values.
// Omit unavailable groups (or pass nil for them). A non-nil empty map means
// the group was read successfully and no items are present.
type Facts map[string]map[string]string

// Change describes one added, removed or changed item at observation time.
type Change struct {
	At     time.Time `json:"at"`
	Group  string    `json:"group"`
	Key    string    `json:"key"`
	Kind   string    `json:"kind"`
	Before string    `json:"before"`
	After  string    `json:"after"`
}

const (
	retention  = 90 * 24 * time.Hour
	maxChanges = 10000
	schema     = `
CREATE TABLE IF NOT EXISTS security_baselines (
    category TEXT PRIMARY KEY, at_ns INTEGER NOT NULL, facts BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS security_changes (
    id INTEGER PRIMARY KEY, at_ns INTEGER NOT NULL, category TEXT NOT NULL, item TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('added','removed','changed')),
    previous TEXT NOT NULL, current TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS security_changes_time ON security_changes(at_ns DESC, id DESC);`
)

// Store shares Router's history file, but has its own connection and tables.
type Store struct{ db *sql.DB }

// Open opens the private database already initialized by history.Open(dir, ...).
// Never create a second history file or modify PRAGMA user_version.
func Open(dir string) (*Store, error) {
	path, err := filepath.Abs(filepath.Join(dir, "router.sqlite"))
	if err != nil {
		return nil, err
	}
	private := func(st os.FileInfo) bool {
		return runtime.GOOS == "windows" || st.Mode().Perm()&0077 == 0
	}
	if st, err := os.Lstat(filepath.Dir(path)); err != nil || !st.IsDir() || !private(st) {
		return nil, errors.New("security changes require a private history directory")
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		st, err := os.Lstat(path + suffix)
		if suffix != "" && os.IsNotExist(err) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || !private(st) {
			return nil, errors.New("security changes require private history files")
		}
	}
	filename := filepath.ToSlash(path)
	if runtime.GOOS == "windows" {
		filename = "/" + filename
	}
	uri := url.URL{Scheme: "file", Path: filename, RawQuery: "mode=rw&_pragma=busy_timeout(3000)&_txlock=immediate"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err == nil {
		if version != 1 {
			err = errors.New("unsupported Router history schema")
		} else {
			_, err = db.Exec(schema)
		}
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close releases this store's connection. Router's activity history stays open.
func (s *Store) Close() error { return s.db.Close() }

func validText(text string, limit int) bool {
	return len(text) <= limit && utf8.ValidString(text) && strings.IndexFunc(text, unicode.IsControl) < 0
}

// Validate a full observation before starting a transaction. Dropping only a
// malformed row could produce a false "removed" event.
func encode(facts Facts) (map[string][]byte, error) {
	result := make(map[string][]byte)
	size := 0
	for group, items := range facts {
		if items == nil {
			continue
		}
		if strings.TrimSpace(group) == "" || !validText(group, 128) || len(items) > 10000 {
			return nil, errors.New("invalid security change group")
		}
		for key, value := range items {
			if strings.TrimSpace(key) == "" || !validText(key, 512) || !validText(value, 512) {
				return nil, errors.New("invalid security change item")
			}
		}
		raw, err := json.Marshal(items)
		if err != nil {
			return nil, err
		}
		size += len(raw) + len(group)
		if size > 4<<20 || len(result) >= 128 {
			return nil, errors.New("security change snapshot too large")
		}
		result[group] = raw
	}
	return result, nil
}

func diff(at time.Time, group string, before, after map[string]string) []Change {
	var out []Change
	for key, value := range before {
		if _, ok := after[key]; !ok {
			out = append(out, Change{At: at, Group: group, Key: key, Kind: "removed", Before: value})
		}
	}
	for key, value := range after {
		previous, ok := before[key]
		kind := "added"
		if ok {
			if value == previous {
				continue
			}
			kind = "changed"
		}
		out = append(out, Change{At: at, Group: group, Key: key, Kind: kind, Before: previous, After: value})
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// Record persists all supplied groups and their changes atomically. The first
// snapshot per group establishes a silent baseline. Replays and older samples
// are ignored per group. Only committed changes are returned for notification.
func (s *Store) Record(ctx context.Context, at time.Time, facts Facts) ([]Change, error) {
	at = at.UTC()
	if at.UnixNano() <= 0 || !time.Unix(0, at.UnixNano()).Equal(at) || at.After(time.Now().Add(time.Minute)) {
		return nil, errors.New("invalid security snapshot time")
	}
	encoded, err := encode(facts)
	if err != nil || len(encoded) == 0 {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var changes []Change
	for _, group := range slices.Sorted(maps.Keys(encoded)) {
		var raw []byte
		var last int64
		err := tx.QueryRowContext(ctx, "SELECT at_ns,facts FROM security_baselines WHERE category=?", group).Scan(&last, &raw)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// First successful observation, including a confirmed empty group.
		case err != nil:
			return nil, err
		case last >= at.UnixNano():
			continue
		case bytes.Equal(raw, encoded[group]):
			// A repeated value still advances the time fence against late samples.
			if _, err = tx.ExecContext(ctx, "UPDATE security_baselines SET at_ns=? WHERE category=?", at.UnixNano(), group); err != nil {
				return nil, err
			}
			continue
		default:
			var before map[string]string
			if json.Unmarshal(raw, &before) != nil || before == nil {
				return nil, errors.New("invalid security baseline")
			}
			changes = append(changes, diff(at, group, before, facts[group])...)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO security_baselines(category,at_ns,facts) VALUES (?,?,?)
            ON CONFLICT(category) DO UPDATE SET at_ns=excluded.at_ns,facts=excluded.facts`, group, at.UnixNano(), encoded[group])
		if err != nil {
			return nil, err
		}
	}
	if len(changes) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO security_changes(at_ns,category,item,kind,previous,current) VALUES(?,?,?,?,?,?)`)
		if err != nil {
			return nil, err
		}
		defer stmt.Close()
		for _, c := range changes {
			if _, err = stmt.ExecContext(ctx, at.UnixNano(), c.Group, c.Key, c.Kind, c.Before, c.After); err != nil {
				return nil, err
			}
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM security_changes WHERE id IN
            (SELECT id FROM security_changes ORDER BY at_ns DESC,id DESC LIMIT -1 OFFSET ?)`, maxChanges); err != nil {
			return nil, err
		}
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM security_changes WHERE at_ns<?", time.Now().Add(-retention).UnixNano()); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return changes, nil
}

// Recent returns the newest changes first (default 100, at most 1000).
func (s *Store) Recent(ctx context.Context, limit int) ([]Change, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT at_ns,category,item,kind,previous,current FROM security_changes
        WHERE at_ns>=? ORDER BY at_ns DESC,id DESC LIMIT ?`, time.Now().Add(-retention).UnixNano(), min(limit, 1000))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		var c Change
		var ns int64
		if err = rows.Scan(&ns, &c.Group, &c.Key, &c.Kind, &c.Before, &c.After); err != nil {
			return nil, err
		}
		c.At = time.Unix(0, ns).UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

// Notify sends one aggregate for a committed batch through Router's existing
// TelegramNotifier. The notifier enforces event opt-in, enabled, quiet hours
// and recipients. No observed keys, groups or values are sent. Call from the
// background monitor, after Record has released the database transaction.
func Notify(n interface{ Notify(string, string, string) }, changes []Change) {
	if n == nil || len(changes) == 0 {
		return
	}
	var added, removed, changed int
	for _, c := range changes {
		switch c.Kind {
		case "added":
			added++
		case "removed":
			removed++
		case "changed":
			changed++
		}
	}
	if added+removed+changed == 0 {
		return
	}
	msg := fmt.Sprintf("Router by Qoncept\nИзменения в защите сервера\nДобавлено %d · Изменено %d · Удалено %d\nПодробнее в разделе «Диагностика» → «История».", added, changed, removed)
	n.Notify("security_changes", "", msg)
}
