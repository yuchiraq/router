package history

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"router/internal/storage"
)

func openTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func readSnapshot(t *testing.T, s *Store, now time.Time) Snapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	got, err := s.Read(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Missed != 0 {
		t.Fatalf("missed %d events", got.Missed)
	}
	return got
}

func TestStoreBanLifecycleAcrossRestarts(t *testing.T) {
	t.Setenv("IP_AUTO_BAN_HITS", "1")
	root := t.TempDir()
	path, dir := filepath.Join(root, "ips.json"), filepath.Join(root, "history")
	const ip, raw = "192.0.2.7", "/internal/path?token=private-test-value"
	s := openTestStore(t, dir)
	rep := storage.NewIPReputationStoreWithSink(path, s.Ban)
	ok, until := rep.MarkSuspicious("::ffff:"+ip, raw)
	if !ok {
		t.Fatal("automatic ban not applied")
	}
	auto := Event{
		IP: ip, Kind: "auto", At: rep.List()[0].BannedAt.UTC(),
		Until: until.UTC(), Hits: 1, Reason: "other",
	}
	if got := readSnapshot(t, s, time.Now()); !slices.Equal(got.Events, []Event{auto}) {
		t.Fatalf("unexpected live ban: %+v", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "router.sqlite"))
	if err != nil || !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) || bytes.Contains(data, []byte(raw)) {
		t.Fatalf("invalid SQLite file or private request retained (%v)", err)
	}

	s = openTestStore(t, dir)
	rep = storage.NewIPReputationStoreWithSink(path, s.Ban)
	if got := readSnapshot(t, s, time.Now()); !slices.Equal(got.Events, []Event{auto}) {
		t.Fatalf("replay changed or duplicated an existing event: %+v", got)
	}
	if !rep.Ban(ip) || rep.Ban(ip) {
		t.Fatal("expected one manual transition")
	}
	manual := Event{IP: ip, Kind: "manual", At: rep.List()[0].BannedAt.UTC(), Hits: 1, Reason: "manual ban"}
	if !rep.Unban(ip) || !rep.Remove(ip) {
		t.Fatal("failed to lift and remove ban")
	}
	// Close must drain the queue, even with no intermediate Read.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	storage.NewIPReputationStoreWithSink(path, s.Ban)
	got := readSnapshot(t, s, time.Now())
	if len(got.Events) != 3 || got.Events[1] != manual || got.Events[2] != auto {
		t.Fatalf("lost or duplicated ban events after removal: %+v", got)
	}
	unban := got.Events[0]
	if unban.IP != ip || unban.Kind != "unban" || unban.Hits != 1 || unban.At.Before(manual.At) || unban.Imported {
		t.Fatalf("invalid unban: %+v", unban)
	}
}

func TestStoreImportsLegacyAndExpiredBans(t *testing.T) {
	root := t.TempDir()
	path, dir := filepath.Join(root, "ips.json"), filepath.Join(root, "history")
	const manual, auto = "192.0.2.10", "192.0.2.11"
	now := time.Now().UTC()
	from, until := now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	data, err := json.Marshal(map[string]any{"entries": map[string]storage.SuspiciousIP{
		manual: {Banned: true},
		auto:   {Banned: true, BannedAt: from, BanUntil: until, AutoBanned: true, Count: 3, Reason: "unknown host"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	want := []Event{
		{IP: auto, Kind: "expired", At: until, Hits: 3},
		{IP: auto, Kind: "auto", At: from, Until: until, Hits: 3, Reason: "unknown host", Imported: true},
		{IP: manual, Kind: "manual", Reason: "manual ban", Imported: true},
	}
	for i := 0; i < 2; i++ {
		s := openTestStore(t, dir)
		rep := storage.NewIPReputationStoreWithSink(path, s.Ban)
		if !rep.IsBanned(manual) || rep.IsBanned(auto) {
			t.Fatal("restored incorrect live decisions")
		}
		if got := readSnapshot(t, s, now); !slices.Equal(got.Events, want) {
			t.Fatalf("load %d: got %+v, want %+v", i, got.Events, want)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOlderActiveBanSurvivesPruningAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	const ip = "192.0.2.89"
	start := time.Now().UTC().Add(-3 * retention)
	for i := range 2 {
		s := openTestStore(t, dir)
		s.Ban(storage.BanEvent{IP: ip, Kind: "manual", At: start, Imported: true})
		snapshot := readSnapshot(t, s, time.Now())
		if len(snapshot.Events) != 0 {
			t.Fatal("Old start fell inside selected date window")
		}
		if err := s.save(nil); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := s.db.QueryRow("SELECT count(*) FROM events JOIN active_bans USING(ip) WHERE at_ns=started_ns AND at_ns=?", start.UnixNano()).Scan(&count); err != nil || count != 1 {
			t.Fatalf("active ban missing: count=%d, error=%v", count, err)
		}
		if i == 1 {
			s.Ban(storage.BanEvent{IP: ip, Kind: "unban", At: time.Now().UTC()})
			snapshot = readSnapshot(t, s, time.Now())
			if len(snapshot.Events) != 1 || snapshot.Events[0].Kind != "unban" {
				t.Fatal("missing release")
			}
			if err := s.db.QueryRow("SELECT count(*) FROM events WHERE kind='manual'").Scan(&count); err != nil || count != 0 {
				t.Fatal("retained an old, released ban", count, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStoreCanonicalAddressesAndDNS(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	first := Event{IP: "192.0.2.12", Domain: "www.example.org", Kind: "dns", At: now.Add(-time.Hour)}
	alias := first
	alias.IP = "::ffff:c000:20c"
	alias.At = alias.At.In(time.FixedZone("local", 3*3600))
	second := first
	second.Domain = "mail.example.org"
	v6 := Event{IP: "2001:db8::1", Domain: first.Domain, Kind: "dns", At: now}
	check := Event{IP: "10.0.0.1", Kind: "check", At: now.Add(-time.Minute)}
	for _, e := range []Event{alias, first, first, second, v6, check} {
		s.Record(e)
	}
	for _, ip := range []string{"not-an-address", "192.0.2.12:443", "fe80::1%test"} {
		s.Record(Event{IP: ip, Kind: "check", At: now})
	}
	got := readSnapshot(t, s, now)
	if want := []Event{v6, check, second, first}; !slices.Equal(got.Events, want) {
		t.Fatalf("got %+v, want %+v", got.Events, want)
	}
	if len(got.Networks) != 3 || got.Networks[first.IP].Kind != "reserved" ||
		got.Networks[v6.IP].Kind != "reserved" || got.Networks[check.IP].Kind != "local" {
		t.Fatalf("unexpected network metadata without a GeoIP database: %+v", got.Networks)
	}
}

func TestStoreImportCannotForgeBanEvents(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	check := Event{IP: "192.0.2.42", At: now, Kind: "check", Imported: true}
	for _, invalid := range []Event{
		{IP: check.IP, At: now, Kind: "auto", Imported: true},
		{IP: check.IP, At: now, Kind: "manual", Imported: true},
		{IP: check.IP, At: now, Kind: "unban", Imported: true},
		{IP: check.IP, At: now, Kind: "expired", Imported: true},
		{IP: check.IP, At: now, Kind: "check"},
		{IP: check.IP, At: now.Add(-retention - time.Hour), Kind: "check", Imported: true},
		{IP: check.IP, At: now.Add(time.Hour), Kind: "check", Imported: true},
		{IP: "invalid", At: now, Kind: "check", Imported: true},
		{IP: check.IP, Domain: "example.org/path", At: now, Kind: "dns", Imported: true},
	} {
		if n, err := s.Import([]Event{check, invalid}); err == nil || n != 0 {
			t.Fatalf("invalid input %+v returned %d (%v)", invalid, n, err)
		}
	}
	if got := readSnapshot(t, s, now); len(got.Events) != 0 {
		t.Fatalf("partial write on invalid import: %+v", got.Events)
	}

	dns := Event{IP: check.IP, At: now.Add(-time.Hour), Kind: "dns", Domain: "Site.Example.ORG.", Imported: true}
	raw := dns
	raw.Reason, raw.Until, raw.Hits = "private request", now.Add(time.Hour), 30
	dns.Domain = "site.example.org"
	if n, err := s.Import([]Event{check, raw, dns}); err != nil || n != 2 {
		t.Fatalf("expected 2 unique rows, got %d (%v)", n, err)
	}
	if n, err := s.Import([]Event{dns, check}); err != nil || n != 0 {
		t.Fatalf("duplicate import inserted %d rows (%v)", n, err)
	}
	if got := readSnapshot(t, s, now); !slices.Equal(got.Events, []Event{check, dns}) {
		t.Fatalf("unexpected report contents after replay: %+v", got.Events)
	}
}

func TestStoreRejectsPrivateFieldsAndMalformedEvents(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	const ip, raw = "192.0.2.53", "/private/token?key=SECRET"
	for _, domain := range []string{"", "192.0.2.1", "example.org:443", "bad..example.org", "example.org" + raw} {
		s.Record(Event{IP: ip, Domain: domain, Kind: "dns", At: now})
	}
	s.Record(Event{IP: ip, Kind: "unknown", At: now})
	s.Record(Event{IP: ip, Kind: "check"})
	s.Record(Event{IP: ip, Domain: raw, Kind: "auto", At: now, Reason: raw})
	s.Record(Event{IP: ip, Kind: "check", At: now.Add(-time.Hour), Reason: raw})
	want := []Event{
		{IP: ip, Kind: "auto", At: now, Reason: "other"},
		{IP: ip, Kind: "check", At: now.Add(-time.Hour)},
	}
	if got := readSnapshot(t, s, now); !slices.Equal(got.Events, want) {
		t.Fatalf("malformed event, private text or loss of valid records: %+v", got.Events)
	}
	var count int
	err := s.db.QueryRow("SELECT count(*) FROM events WHERE instr(domain,?) OR instr(reason,?)", raw, raw).Scan(&count)
	if err != nil || count != 0 {
		t.Fatalf("private request persisted in %d events (%v)", count, err)
	}
}

func TestStoreRetention(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	s := openTestStore(t, dir)
	now := time.Now().UTC()
	cutoff := now.Add(-retention)
	fresh := Event{IP: "192.0.2.20", At: cutoff.Add(time.Hour), Kind: "check"}
	unknown := Event{IP: "192.0.2.21", Kind: "manual", Imported: true, Reason: "manual ban"}
	s.Record(Event{IP: fresh.IP, At: cutoff.Add(-time.Hour), Kind: "check"})
	s.Record(fresh)
	s.Record(unknown)
	if got := readSnapshot(t, s, now); !slices.Equal(got.Events, []Event{fresh, unknown}) {
		t.Fatalf("invalid retention: %+v", got.Events)
	}
	if got := readSnapshot(t, s, now.Add(2*time.Hour)); !slices.Equal(got.Events, []Event{unknown}) {
		t.Fatalf("snapshot included an expired event: %+v", got.Events)
	}
	if got := readSnapshot(t, s, now.Add(retention+time.Hour)); len(got.Events) != 0 {
		t.Fatalf("unknown start date bypassed retention: %+v", got.Events)
	}
	// Simulate elapsed time on disk. A ban with no known start is retained
	// from its import date. A known timestamp must win over the import date.
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("expected 2 persisted events, got %d (%v)", count, err)
	}
	old := cutoff.Add(-time.Hour).UnixNano()
	if _, err := s.db.Exec("UPDATE events SET at_ns=? WHERE at_ns>0", old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE events SET recorded_ns=? WHERE at_ns=0", old); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	if err := s.db.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil || count != 0 {
		t.Fatalf("startup retained %d old events on disk (%v)", count, err)
	}
}

func TestStorePrunesOverflowOnOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	s := openTestStore(t, dir)
	base := time.Now().Add(-time.Hour).UnixNano()
	// Older reports can arrive after newer events. Preserve the newest
	// timestamps even when the last inserted rows are the oldest ones.
	_, err := s.db.Exec(`
		WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<?)
		INSERT INTO events(at_ns,recorded_ns,ip,domain,kind)
		SELECT ?-i,?,'192.0.2.31','','check' FROM seq`, Limit+3, base, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	var count int
	var minAt, maxAt int64
	err = s.db.QueryRow("SELECT count(*), min(at_ns), max(at_ns) FROM events").Scan(&count, &minAt, &maxAt)
	if err != nil || count != Limit || minAt != base-Limit || maxAt != base-1 {
		t.Fatalf("unexpected retained rows: count=%d, range=%d..%d (%v)", count, minAt, maxAt, err)
	}
}

func TestStoreConcurrentRecords(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	const writers, perWriter = 8, 128
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			ip := fmt.Sprintf("10.0.0.%d", i+1)
			for j := range perWriter {
				s.Record(Event{IP: ip, Kind: "check", At: now.Add(-time.Duration(j) * time.Second)})
				if j == perWriter/2 {
					snapshot, err := s.Read(ctx, now)
					if err != nil || snapshot.Networks[ip].Kind != "local" {
						t.Errorf("missing queued events for %s (%v)", ip, err)
					}
				}
			}
		})
	}
	wg.Wait()
	got := readSnapshot(t, s, now)
	if len(got.Networks) != writers || len(got.Events) != writers*perWriter {
		t.Fatalf("got %d networks and %d events", len(got.Networks), len(got.Events))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.Record(Event{IP: "192.0.2.1", Kind: "check", At: now})
	if _, err := s.Read(ctx, now); !errors.Is(err, sql.ErrConnDone) {
		t.Fatalf("reading a closed store: %v", err)
	}
}

func TestStoreBlockedDatabaseDoesNotBlockBan(t *testing.T) {
	s := openTestStore(t, filepath.Join(t.TempDir(), "history"))
	// Hold the only SQLite connection until both the security decision and
	// a cancelled reader return. The queued event must survive cancellation.
	conn, err := s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rep := storage.NewIPReputationStoreWithSink(filepath.Join(t.TempDir(), "ips.json"), s.Ban)
	done := make(chan bool, 1)
	const ip = "192.0.2.65"
	go func() { done <- rep.Ban(ip) }()
	select {
	case ok := <-done:
		if !ok || !rep.IsBanned(ip) {
			t.Fatal("ban did not take effect")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ban waited for SQLite")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Read(ctx, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled snapshot returned %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	got := readSnapshot(t, s, time.Now())
	if len(got.Events) != 1 || got.Events[0].IP != ip || got.Events[0].Kind != "manual" {
		t.Fatalf("queued ban lost: %+v", got.Events)
	}
}

func TestStoreRejectsUnsafeFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "router.sqlite")
	if err := os.Mkdir(path+"-wal", 0700); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, nil); err == nil {
		s.Close()
		t.Fatal("accepted a non-regular WAL file")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created database before checking sidecars")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Remove(path + "-wal"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, nil); err == nil {
		s.Close()
		t.Fatal("accepted a publicly readable history file")
	}
}
