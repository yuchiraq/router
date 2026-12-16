package history

import (
	"bufio"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type JournalStats struct {
	Read, Matched, Inserted int
}

// Local offline migration only. No raw fields or journal identifiers are
// returned, persisted or interpolated into diagnostic messages.
func ImportJournal(in io.Reader) (JournalStats, error) {
	var stats JournalStats
	var config struct {
		Rules map[string]struct{} `json:"rules"`
	}
	raw, err := os.ReadFile("rules.json")
	if err != nil || json.Unmarshal(raw, &config) != nil || config.Rules == nil {
		return stats, errors.New("cannot read route names from rules.json")
	}
	routes := make(map[string]bool, len(config.Rules))
	for rawHost := range config.Rules {
		if domain := CanonicalHost(rawHost); domain != "" {
			routes[domain] = true
		}
	}
	// Do not call Open here: the live service owns schema initialization and
	// reconciliation of active bans. Never create an empty DB on a wrong path.
	db, err := sql.Open("sqlite", "file:history/router.sqlite?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		return stats, errors.New("cannot open existing history database")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var ok int
	if db.QueryRow("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='visits'").Scan(&ok) != nil {
		return stats, errors.New("visits table unavailable, check the Router release and working directory")
	}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 65536), 1024*1024)
	batch := make([]Visit, 0, 256)
	commit := func() error {
		if len(batch) == 0 {
			return nil
		}
		added, err := writeVisits(db, batch)
		if err != nil {
			return errors.New("cannot save request batch")
		}
		stats.Inserted += added
		batch = batch[:0]
		return nil
	}
	for scanner.Scan() {
		stats.Read++
		visit, valid := parseJournalVisit(scanner.Bytes(), routes)
		if !valid {
			continue
		}
		stats.Matched++
		batch = append(batch, visit)
		if len(batch) == cap(batch) {
			if err := commit(); err != nil {
				return stats, err
			}
		}
	}
	if scanner.Err() != nil {
		return stats, errors.New("cannot read journal stream")
	}
	if err := commit(); err != nil {
		return stats, err
	}
	if err := pruneVisits(db, time.Now()); err != nil {
		return stats, errors.New("cannot apply request history limits")
	}
	return stats, nil
}

type journalEntry struct {
	Unit      string          `json:"_SYSTEMD_UNIT"`
	Cursor    string          `json:"__CURSOR"`
	Timestamp string          `json:"__REALTIME_TIMESTAMP"`
	Message   json.RawMessage `json:"MESSAGE"`
}

var accessLine = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(INFO|WARN)\] \[(proxy-forward|blocked-ip|no-rule)\] ([A-Z-]{1,32}) (/[^\s]*|\*) host=([^\s]*) remote=([^\s]+)$`)

func parseJournalVisit(line []byte, routes map[string]bool) (Visit, bool) {
	var entry journalEntry
	if json.Unmarshal(line, &entry) != nil || entry.Unit != "router.service" || entry.Cursor == "" || len(entry.Message) == 0 {
		return Visit{}, false
	}
	micros, err := strconv.ParseInt(entry.Timestamp, 10, 64)
	if err != nil || micros <= 0 {
		return Visit{}, false
	}
	at := time.UnixMicro(micros).UTC()
	var msg string
	switch entry.Message[0] {
	case '"':
		if json.Unmarshal(entry.Message, &msg) != nil {
			return Visit{}, false
		}
	case '[': // journalctl -o json emits byte arrays for non-printable messages.
		var data []byte
		if json.Unmarshal(entry.Message, &data) != nil || !utf8.Valid(data) {
			return Visit{}, false
		}
		msg = string(data)
	default:
		return Visit{}, false
	}
	// ConsoleMux writes reset after the newline, so it can also appear at the
	// beginning of the next MESSAGE. Only accept colour codes at the edges.
	msg = strings.TrimSuffix(strings.TrimPrefix(msg, "\x1b[0m"), "\x1b[0m")
	msg = strings.TrimPrefix(strings.TrimPrefix(msg, "\x1b[34m"), "\x1b[33m")
	if strings.IndexFunc(msg, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) >= 0 {
		return Visit{}, false
	}
	m := accessLine.FindStringSubmatch(msg)
	if m == nil {
		return Visit{}, false
	}
	// A pasted line with an unrelated timestamp must not become an event.
	logged, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], time.Local)
	if err != nil || at.Sub(logged).Abs() > 2*time.Minute {
		return Visit{}, false
	}
	addr := m[7]
	v := Visit{At: at, Method: CleanMethod(m[4]), Path: CleanPath(m[5]), Domain: CanonicalHost(m[6]), Imported: true}
	if m[6] != "" && v.Domain == "" {
		return Visit{}, false
	}
	switch m[3] {
	case "proxy-forward":
		if m[2] != "INFO" || v.Domain == "" {
			return Visit{}, false
		}
		v.Known = true
		v.Outcome = "served"
	case "blocked-ip":
		if m[2] != "WARN" {
			return Visit{}, false
		}
		// The old blocked-ip branch ran before route lookup. Only current rules
		// are available for this grouping, never infer a trigger or status.
		v.Known = routes[v.Domain]
		v.Outcome = "blocked"
	case "no-rule":
		peer, err := netip.ParseAddrPort(addr)
		if m[2] != "WARN" || err != nil || peer.Port() == 0 {
			return Visit{}, false
		}
		addr = peer.Addr().String()
		v.Outcome = "unknown"
	}
	v.IP = canonicalIP(addr)
	if v.IP == "" {
		return Visit{}, false
	}
	digest := sha256.Sum256([]byte(entry.Cursor))
	v.source = digest[:]
	return v, true
}
