package panel

import (
	"context"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"router/internal/linehistory"
	"router/internal/lineusage"
)

const speedTimeout = 90 * time.Second
const speedCooldown = time.Minute

var errSpeedBusy = errors.New("speed test already running")
var errSpeedCooldown = errors.New("speed test cooldown")
var errSpeedUnavailable = errors.New("speed test binary unavailable")
var errSpeedChoice = errors.New("invalid speed test settings")
var errSpeedStore = errors.New("speed test history unavailable")

type speedResult = linehistory.Record
type speedStatus struct {
	State            string               `json:"state"`
	Error            string               `json:"error,omitempty"`
	RetryIn          int                  `json:"retry_in"`
	Last             *speedResult         `json:"last,omitempty"`
	Servers          []speedServer        `json:"servers"`
	Settings         linehistory.Settings `json:"settings"`
	NextAt           time.Time            `json:"nextAt,omitzero"`
	Now              time.Time            `json:"now"`
	Usage            lineusage.Snapshot   `json:"usage"`
	HistoryAvailable bool                 `json:"historyAvailable"`
	SettingsReadOnly bool                 `json:"settingsReadOnly,omitempty"`
}

type SpeedTest struct {
	mu             sync.Mutex
	run            speedRunner
	cancel         context.CancelFunc
	state, message string
	next           time.Time
	last           *speedResult
	servers        []speedServer
	settings       linehistory.Settings
	history        *linehistory.Store
	usage          *lineusage.Monitor
	panelOnly      bool
	closed         bool
	wg             sync.WaitGroup
}

func NewSpeedTest(binary string) *SpeedTest {
	s := &SpeedTest{state: "idle", servers: speedServers("", binary)}
	if len(s.servers) > 0 {
		s.settings.Server = s.servers[0].ID
	}
	return s
}

// Only seed a new database from the environment. Later changes in the panel
// take precedence, including switching off automatic tests.
func StartLineMonitor(ctx context.Context, store *linehistory.Store) *SpeedTest {
	get := func(key string) string { return strings.TrimSpace(os.Getenv(key)) }
	ookla := ""
	if get("ROUTER_OOKLA_ACCEPTED") == "1" {
		ookla = get("ROUTER_OOKLA_BIN")
	}
	s := &SpeedTest{state: "idle", servers: speedServers(ookla, get("ROUTER_SPEEDTEST_BIN")), history: store}
	if len(s.servers) > 0 {
		s.settings.Server = s.servers[0].ID
	}
	first := false
	if store != nil {
		cfg, err := store.Settings()
		if err == nil {
			s.last, err = store.Latest()
		}
		if err != nil {
			log.Printf("Speed test history unavailable: %v", err)
			s.history = nil
		} else if cfg.Server != "" {
			s.settings = cfg
			if node, ok := s.find(cfg.Server); !ok || node.ManualOnly {
				s.settings.Automatic = false
			}
		} else if len(s.servers) > 0 {
			cfg.Server = get("ROUTER_SPEED_DEFAULT")
			if cfg.Server == "" {
				cfg.Server = s.settings.Server
			}
			cfg.Automatic = get("ROUTER_SPEED_AUTO") == "1"
			cfg.ISP = get("ROUTER_SPEED_ISP")
			cfg.TariffDown, _ = strconv.ParseFloat(get("ROUTER_SPEED_DOWN"), 64)
			cfg.TariffUp, _ = strconv.ParseFloat(get("ROUTER_SPEED_UP"), 64)
			if err = s.save(cfg); err != nil {
				log.Printf("Initial speed test settings unavailable: %v", err)
			} else {
				first = cfg.Automatic && get("ROUTER_SPEED_FIRST") == "1" && s.last == nil
			}
		}
	}
	if get("ROUTER_PANEL_ONLY") != "1" {
		s.usage = lineusage.New()
		s.wg.Go(func() { s.usage.Run(ctx) })
		if s.history != nil {
			s.wg.Go(func() { s.schedule(ctx, first) })
		}
	} else {
		s.panelOnly = true
		s.settings.Automatic = false
	}
	return s
}

// The owner cancels the monitor context before closing the history database.
func (s *SpeedTest) Wait() {
	s.mu.Lock()
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *SpeedTest) find(id string) (speedServer, bool) {
	for _, node := range s.servers {
		if node.ID == id {
			return node, true
		}
	}
	if id == "" && s.run != nil {
		return speedServer{run: s.run}, true
	}
	return speedServer{}, false
}

func (s *SpeedTest) save(cfg linehistory.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg.ISP = strings.TrimSpace(cfg.ISP)
	node, ok := s.find(cfg.Server)
	if !ok || cfg.Server == "" || cfg.Automatic && node.ManualOnly || cfg.TariffDown < 0 || cfg.TariffDown > 100000 || cfg.TariffUp < 0 || cfg.TariffUp > 100000 || utf8.RuneCountInString(cfg.ISP) > 100 || strings.IndexFunc(cfg.ISP, unicode.IsControl) >= 0 {
		return errSpeedChoice
	}
	if s.panelOnly || s.closed || s.history == nil || s.history.SaveSettings(cfg) != nil {
		return errSpeedStore
	}
	s.settings = cfg
	return nil
}

func (s *SpeedTest) status() speedStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	remaining := max(time.Duration(0), s.next.Sub(now))
	data := speedStatus{State: s.state, Error: s.message, RetryIn: int((remaining + time.Second - 1) / time.Second), Last: s.last, Servers: s.servers, Settings: s.settings, HistoryAvailable: s.history != nil, Now: now.UTC()}
	if len(s.servers) == 0 && s.run == nil {
		data.State = "disabled"
	}
	if s.settings.Automatic {
		data.NextAt = speedSlot(now).Add(4 * time.Hour)
	}
	data.SettingsReadOnly = s.panelOnly
	if s.usage != nil {
		data.Usage = s.usage.Snapshot()
	}
	return data
}

func (s *SpeedTest) start() error { return s.launch("", time.Time{}, false) }

func (s *SpeedTest) launch(id string, slot time.Time, first bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || (s.run == nil && len(s.servers) == 0) {
		return errSpeedUnavailable
	}
	if !slot.IsZero() && (!s.settings.Automatic || s.history == nil || first && (s.last != nil || !s.next.IsZero())) {
		return errSpeedUnavailable
	}
	if id == "" || !slot.IsZero() {
		id = s.settings.Server
	}
	node, ok := s.find(id)
	if !ok || !slot.IsZero() && node.ManualOnly {
		return errSpeedChoice
	}
	if s.cancel != nil {
		return errSpeedBusy
	}
	now := time.Now().UTC()
	if now.Before(s.next) {
		return errSpeedCooldown
	}
	r := speedResult{At: now, State: "running", Mode: "manual", Server: node.Name, Provider: node.Provider, ServerID: node.ID, TariffDown: s.settings.TariffDown, TariffUp: s.settings.TariffUp, ISP: s.settings.ISP}
	if !slot.IsZero() {
		r.Mode = "auto"
		r.ScheduledAt = slot.UTC()
	}
	if s.usage != nil {
		r.Usage = s.usage.Snapshot()
	}
	var entry int64
	if s.history != nil {
		var err error
		entry, err = s.history.Begin(r, slot)
		if errors.Is(err, linehistory.ErrDuplicate) {
			return err
		}
		if err != nil {
			log.Printf("Speed test history begin: %v", err)
			return errSpeedStore
		}
	}
	if s.usage != nil {
		s.usage.Busy(true)
	}
	ctx, cancel := context.WithTimeout(context.Background(), speedTimeout)
	s.cancel, s.state, s.message = cancel, "running", ""
	s.wg.Go(func() {
		defer cancel()
		value, err := node.run(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cancel = nil
		s.next = time.Now().Add(speedCooldown)
		if s.usage != nil {
			s.usage.Busy(false)
		}
		r.State = "failed"
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			r.State = "cancelled"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			r.Error = "Тест не завершился за 90 секунд."
		case errors.Is(err, errSpeedUnavailable):
			r.Error = "CLI недоступен. Проверьте путь и права запуска на сервере."
		case errors.Is(err, errSpeedMismatch):
			r.Error = "Speedtest вернул другой узел или страну. Результат исключён."
		case err != nil:
			r.Error = "Не удалось измерить скорость. Проверьте соединение сервера с выбранным узлом."
		default:
			r.State = "done"
			r.Download, r.Upload, r.Ping, r.Jitter, r.Loss = value.Download, value.Upload, value.Ping, value.Jitter, value.Loss
			r.Received, r.Sent, r.ResultURL = value.Received, value.Sent, value.ResultURL
			if value.Server != "" {
				r.Server = value.Server
			}
			s.last = &r
		}
		s.state, s.message = r.State, r.Error
		if s.history != nil {
			if err := s.history.Finish(entry, r); err != nil {
				log.Printf("Speed test history finish: %v", err)
				s.message = "Результат не удалось записать в историю."
			}
		}
	})
	return nil
}

func (s *SpeedTest) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.state = "stopping"
		s.cancel()
	}
}

// 01, 05, 09, 13, 17, 21 local time. No backfill when the server was offline.
func speedSlot(at time.Time) time.Time {
	t := at.In(linehistory.Minsk())
	h := t.Hour() - (t.Hour()+3)%4
	return time.Date(t.Year(), t.Month(), t.Day(), h, 0, 0, 0, t.Location())
}

func (s *SpeedTest) schedule(ctx context.Context, first bool) {
	timer := time.NewTimer(65 * time.Second) // Collect a full pre-test window.
	defer timer.Stop()
	var handled time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		now := time.Now()
		slot := speedSlot(now)
		if now.Sub(slot) < 10*time.Minute {
			if !handled.Equal(slot) {
				err := s.launch("", slot, false)
				if err == nil || errors.Is(err, linehistory.ErrDuplicate) {
					handled = slot
				}
			}
		} else if first && slot.Add(4*time.Hour).Sub(now) > 10*time.Minute {
			_ = s.launch("", now, true)
		}
		first = false
		timer.Reset(15 * time.Second)
	}
}
