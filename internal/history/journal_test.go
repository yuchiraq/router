package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"router/internal/storage"
)

func legacyLine(t *testing.T, at time.Time, cursor, msg string, ansiBytes bool) []byte {
	t.Helper()
	var message any = msg
	if ansiBytes {
		numbers := make([]int, len(msg))
		for i, b := range []byte(msg) {
			numbers[i] = int(b)
		}
		message = numbers
	}
	line, err := json.Marshal(map[string]any{
		"_SYSTEMD_UNIT": "router.service", "__REALTIME_TIMESTAMP": strconv.FormatInt(at.UnixMicro(), 10),
		"__CURSOR": cursor, "MESSAGE": message,
	})
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestJournalVisitParse(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Microsecond)
	stamp := at.Local().Format("2006/01/02 15:04:05")
	cases := []struct {
		item, ip, domain, path, outcome string
		known                           bool
	}{
		{"[INFO] [proxy-forward] GET /api/contact?token=private host=SITE.Test:443 remote=::ffff:192.0.2.3", "192.0.2.3", "site.test", "/api/contact", "served", true},
		{"[WARN] [blocked-ip] POST /object/private/documents/173/pdf host=SITE.Test. remote=2001:0db8::1", "2001:db8::1", "site.test", "/object/~/documents/~/pdf", "blocked", true},
		{"[WARN] [blocked-ip] GET /login host=unknown.test remote=192.0.2.5", "192.0.2.5", "unknown.test", "/login", "blocked", false},
		{"[WARN] [no-rule] GET / host=site.test remote=[2001:db8::3]:1234", "2001:db8::3", "site.test", "/", "unknown", false},
		{"[WARN] [no-rule] GET / host= remote=192.0.2.5:443", "192.0.2.5", "", "/", "unknown", false},
	}
	for _, tc := range cases {
		plain := stamp + " " + tc.item
		colour := "\x1b[33m"
		if tc.outcome == "served" {
			colour = "\x1b[34m"
		}
		for i, msg := range []string{plain, colour + plain + "\x1b[0m", "\x1b[0m" + colour + plain} {
			v, ok := parseJournalVisit(legacyLine(t, at, "journal-key", msg, i > 0), map[string]bool{"site.test": true})
			digest := sha256.Sum256([]byte("journal-key"))
			if !ok || !v.Imported || v.Status != 0 || !v.BanAt.IsZero() || v.IP != tc.ip || v.Domain != tc.domain || v.Known != tc.known || v.Path != tc.path || v.Outcome != tc.outcome || !at.Equal(v.At) || !bytes.Equal(v.source, digest[:]) {
				t.Fatalf("unexpected projection %d, %+v", i, v)
			}
		}
	}
}

func TestJournalVisitParseRejectsUntrustedLines(t *testing.T) {
	at := time.Now().UTC()
	stamp := at.Local().Format("2006/01/02 15:04:05")
	valid := stamp + " [INFO] [proxy-forward] GET /login host=site.test remote=192.0.2.4"
	for _, msg := range []string{
		"prefix " + valid, valid + " suffix", valid + "\n" + valid, valid + "\r", valid + "\x1b[1m",
		strings.Replace(valid, "/login", "/login\nhost=evil", 1),
		strings.Replace(valid, "/login", "/login host=other.test remote=192.0.2.1", 1),
		strings.Replace(valid, "/login", "/\x1b[0m", 1),
		strings.Replace(valid, "[INFO]", "[WARN]", 1),
		strings.Replace(valid, "proxy-forward", "no-rule", 1),
		strings.Replace(valid, "site.test", "password@site.test", 1),
		strings.Replace(valid, "site.test", "site.test/private", 1),
		strings.Replace(valid, "192.0.2.4", "192.0.2.4:443", 1),
		strings.Replace(valid, "192.0.2.4", "::ffff:0.0.0.0", 1),
		strings.Replace(valid, "192.0.2.4", "fe80::1%net0", 1),
		strings.Replace(valid, stamp, "2019/10/01 14:01:09", 1),
		stamp + " [WARN] [no-rule] GET / host=site.test remote=192.0.2.4",
	} {
		if _, ok := parseJournalVisit(legacyLine(t, at, "key", msg, true), nil); ok {
			t.Errorf("accepted malformed log %q", msg)
		}
	}
	for _, raw := range [][]byte{
		[]byte("{}"), legacyLine(t, at, "", valid, false),
		bytes.ReplaceAll(legacyLine(t, at, "k", valid, false), []byte("router.service"), []byte("another.service")),
	} {
		if _, ok := parseJournalVisit(raw, nil); ok {
			t.Error("accepted invalid provenance")
		}
	}
}

func TestJournalImportBatchAndReplay(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("rules.json", []byte(`{"rules":{"Site.Test:443":{"target":"private"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportJournal(strings.NewReader("")); err == nil {
		t.Fatal("created database on missing path")
	}
	s, err := Open("history", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	s.Ban(storage.BanEvent{IP: "192.0.2.42", At: at, Kind: "manual"})
	if err := s.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stamp := at.Local().Format("2006/01/02 15:04:05")
	msg := "\x1b[0m\x1b[33m" + stamp + " [WARN] [blocked-ip] GET /s/user-secret/file/secret.png?key=private host=site.test remote=192.0.2.42"
	var buf bytes.Buffer
	const total = 257
	for i := range total {
		buf.Write(legacyLine(t, at, fmt.Sprintf("cursor-%d", i), msg, true))
		buf.WriteByte('\n')
	}
	buf.WriteString("malformed\n")
	for i, want := range []int{total, 0} {
		got, err := ImportJournal(bytes.NewReader(buf.Bytes()))
		if err != nil || got.Read != total+1 || got.Matched != total || got.Inserted != want {
			t.Fatalf("import %d: %+v %v", i, got, err)
		}
	}
	var active, matching int
	if err := s.db.QueryRow("SELECT count(*) FROM active_bans").Scan(&active); err != nil || active != 1 {
		t.Fatalf("changed live ban state: %d %v", active, err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM visits WHERE ip='192.0.2.42' AND domain='site.test' AND known=1
  AND method='GET' AND path='/s/~/file/~' AND outcome='blocked' AND status=0 AND ban_at_ns=0
  AND length(source)=32 AND at_ns=?`, at.UnixNano()).Scan(&matching); err != nil || matching != total {
		t.Fatalf("unexpected projections: %d %v", matching, err)
	}
}
