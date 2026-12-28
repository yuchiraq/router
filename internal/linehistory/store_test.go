package linehistory

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"router/internal/history"
	"router/internal/lineusage"
)

// Open through the activity journal, as the live daemon does.
func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "history")
	h, err := history.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s, dir
}

func begin(t *testing.T, s *Store, r Record, slot time.Time) int64 {
	t.Helper()
	id, err := s.Begin(r, slot)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustHistory(t *testing.T, s *Store, days int, server string) Report {
	t.Helper()
	data, err := s.History(days, server, false)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSettingsAndRestart(t *testing.T) {
	s, dir := newStore(t)
	if cfg, err := s.Settings(); err != nil || cfg != (Settings{}) {
		t.Fatal(cfg, err)
	}
	if r, err := s.Latest(); err != nil || r != nil {
		t.Fatal(r, err)
	}
	if data := mustHistory(t, s, 30, ""); data.Records == nil || data.Days == nil || data.Summary.Total != 0 {
		t.Fatal(data)
	}
	cfg := Settings{Server: "speed-minsk", Automatic: true, TariffDown: 100, TariffUp: 50}
	if err := s.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	for _, x := range []float64{-1, math.Inf(1), math.NaN()} {
		if err := s.SaveSettings(Settings{TariffDown: x}); err == nil {
			t.Fatal("invalid setting", x)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	slot := now.Add(-time.Hour)
	errPackets := uint64(1)
	pre := lineusage.Snapshot{At: slot, Server: &lineusage.Sample{Name: "eth0", RX: 1.75, TX: 2.25, Seconds: 60, RXErrors: &errPackets}, WANState: "unavailable"}
	id := begin(t, s, Record{At: slot, ServerID: cfg.Server, Usage: pre, Server: "Минск", Provider: "Local"}, slot)
	if data := mustHistory(t, s, 7, ""); data.Summary.Running != 1 || data.Summary.Done != 0 {
		t.Fatal(data)
	}
	cfg.TariffDown = 150
	if err := s.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(id, Record{State: "done", Download: 77, Upload: 36, Received: 100, Sent: 250}); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(id, Record{State: "cancelled"}); err == nil {
		t.Fatal("completed run changed")
	}
	begin(t, s, Record{At: now, ServerID: cfg.Server}, now)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if loaded, err := st.Settings(); err != nil || loaded != cfg {
		t.Fatal(loaded, err)
	}
	if _, err := st.Begin(Record{ServerID: "another"}, now.In(minsk)); !errors.Is(err, ErrDuplicate) {
		t.Fatal("slot was claimed before restart", err)
	}
	report := mustHistory(t, st, 7, cfg.Server)
	if report.Summary.Total != 2 || report.Summary.Done != 1 || report.Summary.Interrupted != 1 || report.Records[0].Error == "" || report.Summary.AvgDownload != 77 {
		t.Fatal(report.Summary)
	}
	latest, err := st.Latest()
	if err != nil || latest == nil || latest.Download != 77 || latest.At != slot || latest.TariffDown != 100 || latest.ServerID != cfg.Server || latest.Mode != "auto" || latest.ScheduledAt != slot {
		t.Fatal(latest, err)
	}
	if latest.Usage.Server == nil || latest.Usage.Server.RXErrors == nil || *latest.Usage.Server.RXErrors != 1 || latest.Usage.WAN != nil {
		t.Fatal("background missing", latest.Usage)
	}
	var version int
	if err := st.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 1 {
		t.Fatal("journal version", version, err)
	}
}

func TestDuplicateAndTerminalOutcomes(t *testing.T) {
	s, dir := newStore(t)
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	slot := time.Now().UTC().Add(-time.Minute)
	var success atomic.Int64
	var wg sync.WaitGroup
	for _, st := range []*Store{s, other, s, other} {
		wg.Go(func() {
			id, err := st.Begin(Record{At: slot, ServerID: "test"}, slot)
			if errors.Is(err, ErrDuplicate) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			success.Add(1)
			if err := st.Finish(id, Record{State: "failed", Error: "Тайм-аут"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal(success.Load())
	}
	for i := 0; i < 2; i++ {
		id := begin(t, s, Record{At: slot, ServerID: "test"}, time.Time{})
		for _, invalid := range []Record{{State: "done", Download: -1}, {State: "done", Ping: math.Inf(1)}, {State: "done", Loss: new(105.0)}, {State: "running"}, {State: "done", ServerID: "wrong"}} {
			if err := s.Finish(id, invalid); err == nil {
				t.Fatal(invalid)
			}
		}
		if err := s.Finish(id, Record{State: "cancelled"}); err != nil {
			t.Fatal(err)
		}
	}
	report := mustHistory(t, s, 7, "")
	if report.Summary.Cancelled != 2 || report.Summary.Failed != 1 || report.Summary.AvgLoss != nil || report.Summary.Done != 0 {
		t.Fatal(report)
	}
	if latest, err := s.Latest(); latest != nil || err != nil {
		t.Fatal(latest, err)
	}
}

func TestMinskWindowAndDailyAggregation(t *testing.T) {
	s, _ := newStore(t)
	// The local day starts at 21:00 UTC. Evening spans [15:00,20:00) UTC.
	midnight := startDay(time.Now(), 2)
	if midnight.UTC().Hour() != 21 {
		t.Fatal("unexpected local midnight", midnight)
	}
	for i, offset := range []time.Duration{-time.Second, 0, 18*time.Hour - time.Second, 18 * time.Hour, 23*time.Hour - time.Second, 23 * time.Hour} {
		node := "node-a"
		if i == 5 {
			node = "node-b"
		}
		id := begin(t, s, Record{At: midnight.Add(offset).UTC(), ServerID: node}, time.Time{})
		row := Record{State: "done", Download: float64(i * 10), Upload: float64(i), Ping: 8, Jitter: 0.25, Received: 25, Sent: 50}
		if i == 3 {
			row.Loss = new(0.0)
		}
		if i == 4 {
			row.Loss = new(2.0)
		}
		if err := s.Finish(id, row); err != nil {
			t.Fatal(err)
		}
	}
	all := mustHistory(t, s, 3, "")
	if len(all.Days) != 2 || all.Days[0].Summary.Done != 5 || all.Days[1].Summary.Done != 1 || all.Summary.AvgDownload != 25 || all.Summary.MinDownload != 0 || all.Summary.MaxUpload != 5 {
		t.Fatal(all)
	}
	recent := mustHistory(t, s, 2, "")
	a, b := recent.Summary, recent.Evening
	if len(recent.Days) != 1 || recent.Days[0].Date != recent.From || !recent.Records[0].At.After(recent.Records[1].At) || a.Total != 5 || a.MinDownload != 10 || a.MaxDownload != 50 || a.AvgDownload != 30 || a.Received != 125 || a.Sent != 250 || a.AvgJitter != .25 || a.AvgPing != 8 {
		t.Fatal(recent)
	}
	if b.Total != 2 || b.MinDownload != 30 || b.MaxDownload != 40 || b.AvgDownload != 35 || b.AvgLoss == nil || *b.AvgLoss != 1 || a.AvgLoss == nil || *a.AvgLoss != 1 || a.LossSamples != 2 {
		t.Fatal(b)
	}
	if len(mustHistory(t, s, 2, "node-a").Records) != 4 || len(mustHistory(t, s, 2, "' OR 1=1 --").Records) != 0 {
		t.Fatal("server filter")
	}
	if _, err := json.Marshal(recent); err != nil {
		t.Fatal(err)
	}
}

func TestRetentionAndBoundedQuery(t *testing.T) {
	s, _ := newStore(t)
	cutoff := startDay(time.Now(), Days)
	for _, moment := range []time.Time{cutoff.Add(-time.Hour), cutoff.Add(time.Hour), time.Now().UTC()} {
		id := begin(t, s, Record{At: moment}, time.Time{})
		if err := s.Finish(id, Record{State: "done"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{-1, 0, Days + 1} {
		if _, err := s.History(n, "", false); err == nil {
			t.Fatal(n)
		}
	}
	var actual int
	if err := s.db.QueryRow("SELECT count(*) FROM line_measurements").Scan(&actual); err != nil || actual != 2 {
		t.Fatal(actual, err)
	}
	if got := mustHistory(t, s, Days, ""); len(got.Records) != 2 {
		t.Fatal(got)
	}
}

func TestSafeCSV(t *testing.T) {
	at := time.Date(2026, 1, 1, 16, 30, 0, 0, time.UTC)
	done := Record{At: at, State: "done", Server: "\t=FORMULA", ServerID: "+123", Provider: "\u200b@abc", TariffDown: 100, Download: 12.25, Loss: new(0.0),
		Usage: lineusage.Snapshot{At: at, Server: &lineusage.Sample{Name: "eth0", RXErrors: new(uint64(0)), RX: 2, TX: 3, Seconds: 55}}}
	report := Report{Records: []Record{done, {At: at, State: "failed", Error: "  -bad;value\nnext", ScheduledAt: at, Mode: "auto"}}}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, report); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), "\ufeff") {
		t.Fatal("UTF-8 BOM missing")
	}
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(buf.String(), "\ufeff")))
	reader.Comma = ';'
	rows, err := reader.ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatal(rows, err)
	}
	if r := rows[1]; r[0] != "2026-01-01 19:30:00" || r[1] != "Да" || r[4] != "'@abc" || r[5] != "'+123" || r[6] != "'=FORMULA" || r[11] != "12,250" || r[13] != "12,250" || r[17] != "0,000" || r[26] != "0" || r[30] != "" {
		t.Fatal(r)
	}
	if r := rows[2]; r[2] != "Автоматически" || r[8] != "'-bad;value next" || r[11] != "" || r[12] != "" || r[17] != "" || r[26] != "" {
		t.Fatal(r)
	}
	if err := WriteCSV(failedWriter{}, report); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestTariffEvidenceAndQuietWAN(t *testing.T) {
	s, _ := newStore(t)
	cfg := Settings{Server: "minsk", TariffDown: 100, TariffUp: 50, ISP: strings.Repeat("Б", 100)}
	if err := s.SaveSettings(cfg); err != nil {
		t.Fatal(err)
	}
	for _, isp := range []string{strings.Repeat("Б", 101), "\nunsafe"} {
		if err := s.SaveSettings(Settings{ISP: isp}); err == nil {
			t.Fatal("invalid ISP saved")
		}
	}
	const result = "https://www.speedtest.net/result/c/efa65cb5-7498-4110-aa83-0eb670df2119"
	r := Record{ServerID: cfg.Server, Usage: lineusage.Snapshot{WAN: &lineusage.Sample{RX: 4.99, TX: 2.49, Seconds: 30}, WANState: "ready"}}
	id := begin(t, s, r, time.Time{})
	changed := Settings{ISP: "Другой оператор", TariffDown: 20, TariffUp: 10}
	if err := s.SaveSettings(changed); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(id, Record{State: "done", ISP: changed.ISP, ResultURL: result}); err != nil {
		t.Fatal(err)
	}
	report := mustHistory(t, s, 1, cfg.Server)
	if len(report.Records) != 1 {
		t.Fatal(report)
	}
	first := report.Records[0]
	if first.ISP != cfg.ISP || first.ResultURL != result || first.TariffUp != 50 || quietWAN(first) != "Да" {
		t.Fatal(first)
	}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Фон WAN < 5% тарифа") || !strings.Contains(buf.String(), ";Да;"+cfg.ISP+";"+result+"\r\n") {
		t.Fatal(buf.String())
	}
	first.Usage.WAN.TX = 2.5
	if quietWAN(first) != "Нет" {
		t.Fatal("upload reached threshold")
	}
	first.Usage.WAN.RX, first.Usage.WAN.TX = 5, 1
	if quietWAN(first) != "Нет" {
		t.Fatal("download reached threshold")
	}
	first.Usage.WAN.Seconds = 29
	if quietWAN(first) != "Нет данных" {
		t.Fatal("short sample")
	}
	first.Usage.WAN.Seconds = 60
	first.TariffUp = 0
	if quietWAN(first) != "Нет данных" {
		t.Fatal("unknown tariff")
	}
	first.TariffUp = 50
	first.Usage.WAN = nil
	first.Usage.Server = &lineusage.Sample{Seconds: 60}
	if quietWAN(first) != "Нет данных" {
		t.Fatal("server alone cannot prove WAN quiet")
	}
	id = begin(t, s, r, time.Time{})
	if err := s.Finish(id, Record{State: "done", ResultURL: "https://www.speedtest.net@other.test/result/invalid"}); err != nil {
		t.Fatal(err)
	}
	if latest, err := s.Latest(); err != nil || latest.ResultURL != "" || latest.ISP != changed.ISP {
		t.Fatal(latest, err)
	}
}

func TestOpenRequiresExistingPrivateDatabase(t *testing.T) {
	dir := t.TempDir()
	if s, err := Open(dir); err == nil {
		s.Close()
		t.Fatal("created database")
	}
	path := filepath.Join(dir, "router.sqlite")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created database", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir); err == nil {
		s.Close()
		t.Fatal("symlink accepted")
	}
}
