// Package linehistory stores server bandwidth measurements in Router's private
// history database. The activity journal owns the file and its schema version.
package linehistory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
	"router/internal/lineusage"
)

const Days = 365

var ErrDuplicate = errors.New("speed test slot already reserved")
var minsk = func() *time.Location {
	loc, err := time.LoadLocation("Europe/Minsk")
	if err != nil {
		// Modern Minsk is UTC+03 even on systems without a zoneinfo database.
		return time.FixedZone("Europe/Minsk", 3*60*60)
	}
	return loc
}()

// Minsk is the time zone used for scheduling and grouping measurements.
func Minsk() *time.Location { return minsk }

type Settings struct {
	ISP        string  `json:"isp"`
	Server     string  `json:"server"`
	Automatic  bool    `json:"automatic"`
	TariffDown float64 `json:"tariffDown"`
	TariffUp   float64 `json:"tariffUp"`
}

// At is the actual start, ScheduledAt the automatic slot. A test crossing
// midnight belongs to the day during which it began.
type Record struct {
	ISP         string             `json:"isp,omitempty"`
	ResultURL   string             `json:"resultUrl,omitempty"`
	At          time.Time          `json:"at"`
	ScheduledAt time.Time          `json:"scheduledAt,omitzero"`
	State       string             `json:"state"`
	Server      string             `json:"server"`
	Provider    string             `json:"provider"`
	ServerID    string             `json:"serverId"`
	Mode        string             `json:"mode"`
	Error       string             `json:"error,omitempty"`
	Download    float64            `json:"download"`
	Upload      float64            `json:"upload"`
	Ping        float64            `json:"ping"`
	Jitter      float64            `json:"jitter"`
	Loss        *float64           `json:"loss,omitempty"`
	Received    uint64             `json:"received"`
	Sent        uint64             `json:"sent"`
	Usage       lineusage.Snapshot `json:"usage"`
	TariffDown  float64            `json:"tariffDown"`
	TariffUp    float64            `json:"tariffUp"`
}

const schema = `
CREATE TABLE IF NOT EXISTS line_settings (
    id INTEGER PRIMARY KEY CHECK(id=1), server TEXT NOT NULL, automatic INTEGER NOT NULL, isp TEXT NOT NULL DEFAULT '',
    tariff_down REAL NOT NULL, tariff_up REAL NOT NULL
);
-- A NULL slot is a manual test. SQLite allows multiple NULLs in a UNIQUE column.
CREATE TABLE IF NOT EXISTS line_measurements (
    id INTEGER PRIMARY KEY AUTOINCREMENT, started_ns INTEGER NOT NULL,
    slot_ns INTEGER UNIQUE, server_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('running','done','failed','cancelled','interrupted')),
    measurement BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS line_by_start ON line_measurements(started_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS line_by_server ON line_measurements(server_id, started_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS line_last_success ON line_measurements(started_ns DESC, id DESC) WHERE state='done';`

type Store struct{ db *sql.DB }

// Open is called once at daemon startup, after history.Open. Before scheduling
// more work, retain unfinished runs as interruptions rather than false zeroes.
func Open(dir string) (*Store, error) {
	path, err := filepath.Abs(filepath.Join(dir, "router.sqlite"))
	if err != nil {
		return nil, err
	}
	for _, p := range []string{filepath.Dir(path), path, path + "-wal", path + "-shm", path + "-journal"} {
		st, err := os.Lstat(p)
		if p != path && p != filepath.Dir(path) && os.IsNotExist(err) {
			continue
		}
		if err != nil || (p == filepath.Dir(path) && !st.IsDir()) || (p != filepath.Dir(path) && !st.Mode().IsRegular()) || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
			return nil, errors.New("speed tests require private history files")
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
	if err := initialize(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func initialize(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 1 {
		return errors.New("unsupported Router history schema")
	}
	if _, err = tx.Exec(schema); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE line_measurements SET state='interrupted' WHERE state='running'"); err != nil {
		return err
	}
	if err = prune(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func prune(tx *sql.Tx) error {
	_, err := tx.Exec("DELETE FROM line_measurements WHERE started_ns<?", startDay(time.Now(), Days).UnixNano())
	return err
}

func (s *Store) Close() error { return s.db.Close() }

type settingsReader interface {
	QueryRow(query string, args ...any) *sql.Row
}

func readSettings(db settingsReader) (Settings, error) {
	var cfg Settings
	err := db.QueryRow("SELECT server,automatic,tariff_down,tariff_up,isp FROM line_settings WHERE id=1").Scan(&cfg.Server, &cfg.Automatic, &cfg.TariffDown, &cfg.TariffUp, &cfg.ISP)
	if err == sql.ErrNoRows {
		return Settings{}, nil
	}
	return cfg, err
}

func (s *Store) Settings() (Settings, error) { return readSettings(s.db) }

func metric(v float64) bool { return v >= 0 && !math.IsInf(v, 0) }

func (s *Store) SaveSettings(cfg Settings) error {
	if len(cfg.Server) > 256 || !metric(cfg.TariffDown) || !metric(cfg.TariffUp) ||
		!utf8.ValidString(cfg.ISP) || utf8.RuneCountInString(cfg.ISP) > 100 || strings.IndexFunc(cfg.ISP, unicode.IsControl) >= 0 {
		return errors.New("invalid speed test settings")
	}
	_, err := s.db.Exec(`INSERT INTO line_settings(id,server,automatic,tariff_down,tariff_up,isp) VALUES(1,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET server=excluded.server,automatic=excluded.automatic,
        tariff_down=excluded.tariff_down,tariff_up=excluded.tariff_up,isp=excluded.isp`, cfg.Server, cfg.Automatic, cfg.TariffDown, cfg.TariffUp, cfg.ISP)
	return err
}

// Begin atomically records the test, pre-test line use and current tariff
// before any bandwidth is consumed. The scheduled slot survives all outcomes.
func (s *Store) Begin(r Record, slot time.Time) (int64, error) {
	if r.At.IsZero() {
		r.At = time.Now()
	}
	r.At = r.At.UTC()
	r.State = "running"
	r.Error, r.ResultURL = "", ""
	r.Download, r.Upload, r.Ping, r.Jitter, r.Loss = 0, 0, 0, 0, nil
	r.Received, r.Sent = 0, 0
	r.ScheduledAt = slot.UTC()
	var key any
	r.Mode = "manual"
	if !slot.IsZero() {
		key = slot.UnixNano()
		r.Mode = "auto"
	}
	if len(r.ServerID) > 256 || len(r.Provider) > 256 || len(r.Server) > 1024 {
		return 0, errors.New("invalid speed test server")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err = prune(tx); err != nil {
		return 0, err
	}
	cfg, err := readSettings(tx)
	if err != nil {
		return 0, err
	}
	r.TariffDown, r.TariffUp, r.ISP = cfg.TariffDown, cfg.TariffUp, cfg.ISP
	raw, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	result, err := tx.Exec(`INSERT INTO line_measurements(started_ns,slot_ns,server_id,state,measurement)
        VALUES(?,?,?,'running',?) ON CONFLICT(slot_ns) DO NOTHING`, r.At.UnixNano(), key, r.ServerID, raw)
	if err != nil {
		return 0, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, ErrDuplicate
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) Finish(id int64, r Record) error {
	switch r.State {
	case "done":
		if !metric(r.Download) || !metric(r.Upload) || !metric(r.Ping) || !metric(r.Jitter) ||
			r.Loss != nil && (!metric(*r.Loss) || *r.Loss > 100) {
			return errors.New("invalid speed test metrics")
		}
	case "failed", "cancelled", "interrupted":
	default:
		return errors.New("invalid speed test outcome")
	}
	if len(r.Error) > 2048 || len(r.Server) > 1024 {
		return errors.New("speed test result too large")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	original, err := scan(tx.QueryRow("SELECT state,measurement FROM line_measurements WHERE id=? AND state='running'", id))
	if err != nil {
		return err
	}
	if r.ServerID != "" && original.ServerID != r.ServerID || r.Mode != "" && original.Mode != r.Mode {
		return errors.New("speed test metadata mismatch")
	}
	original.State, original.Error = r.State, r.Error
	if r.Server != "" {
		original.Server = r.Server
	}
	original.Received, original.Sent = r.Received, r.Sent
	if r.State == "done" {
		original.Download, original.Upload, original.Ping, original.Jitter, original.Loss = r.Download, r.Upload, r.Ping, r.Jitter, r.Loss
		original.Error = ""
		if u, err := url.Parse(r.ResultURL); err == nil && len(r.ResultURL) <= 512 && u.Scheme == "https" && u.User == nil &&
			(u.Host == "www.speedtest.net" || u.Host == "speedtest.net") && strings.HasPrefix(u.Path, "/result/") && u.RawQuery == "" && u.Fragment == "" {
			original.ResultURL = r.ResultURL
		}
	}
	raw, err := json.Marshal(original)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE line_measurements SET state=?,measurement=? WHERE id=?", original.State, raw, id); err != nil {
		return err
	}
	return tx.Commit()
}

func scan(row interface{ Scan(...any) error }) (Record, error) {
	var state string
	var raw []byte
	var r Record
	if err := row.Scan(&state, &raw); err != nil {
		return r, err
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Record{}, err
	}
	r.State = state
	if state == "interrupted" && r.Error == "" {
		r.Error = "Проверка прервана при перезапуске Router."
	}
	return r, nil
}

func (s *Store) Latest() (*Record, error) {
	start := startDay(time.Now(), Days)
	r, err := scan(s.db.QueryRow(`SELECT state,measurement FROM line_measurements WHERE started_ns>=?
         AND state='done' ORDER BY started_ns DESC,id DESC LIMIT 1`, start.UnixNano()))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func startDay(now time.Time, days int) time.Time {
	local := now.In(minsk)
	return time.Date(local.Year(), local.Month(), local.Day()+1-days, 0, 0, 0, 0, minsk)
}

func (s *Store) History(days int, server string, automaticOnly bool) (Report, error) {
	if days < 1 || days > Days || len(server) > 256 {
		return Report{}, errors.New("invalid speed test history filter")
	}
	now := time.Now().In(minsk)
	from := startDay(now, days)
	report := Report{From: from.Format(time.DateOnly), To: now.Format(time.DateOnly), Server: server, Records: []Record{}, Days: []Day{}}
	query := "SELECT state,measurement FROM line_measurements WHERE started_ns>=? AND started_ns<=?"
	args := []any{from.UnixNano(), now.UnixNano()}
	if automaticOnly {
		query += " AND slot_ns IS NOT NULL"
	}
	if server != "" {
		query += " AND server_id=?"
		args = append(args, server)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY started_ns DESC,id DESC", args...)
	if err != nil {
		return Report{}, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return Report{}, err
		}
		report.add(item)
	}
	if err = rows.Err(); err != nil {
		return Report{}, err
	}
	return report, nil
}
