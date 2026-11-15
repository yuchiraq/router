package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
)

const speedTimeout = 90 * time.Second
const speedCooldown = time.Minute

var errSpeedBusy = errors.New("speed test already running")
var errSpeedCooldown = errors.New("speed test cooldown")
var errSpeedUnavailable = errors.New("speed test binary unavailable")

type speedResult struct {
	Download float64   `json:"download"`
	Upload   float64   `json:"upload"`
	Ping     float64   `json:"ping"`
	Jitter   float64   `json:"jitter"`
	Server   string    `json:"server"`
	At       time.Time `json:"at"`
}

type speedStatus struct {
	State   string       `json:"state"`
	Error   string       `json:"error,omitempty"`
	RetryIn int          `json:"retry_in"`
	Last    *speedResult `json:"last,omitempty"`
}

type SpeedTest struct {
	mu      sync.Mutex
	run     func(context.Context) (speedResult, error)
	cancel  context.CancelFunc
	state   string
	message string
	next    time.Time
	last    *speedResult
}

// The panel never supplies an executable, test host or command-line arguments.
func NewSpeedTest(binary string) *SpeedTest {
	test := &SpeedTest{state: "idle"}
	if filepath.IsAbs(binary) {
		test.run = func(ctx context.Context) (speedResult, error) { return runLibreSpeed(ctx, binary) }
	}
	return test
}

func (s *SpeedTest) status() speedStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.run == nil {
		return speedStatus{State: "disabled"}
	}
	remaining := max(time.Duration(0), time.Until(s.next))
	return speedStatus{State: s.state, Error: s.message, RetryIn: int((remaining + time.Second - 1) / time.Second), Last: s.last}
}

func (s *SpeedTest) start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.run == nil {
		return errSpeedUnavailable
	}
	if s.cancel != nil {
		return errSpeedBusy
	}
	if time.Now().Before(s.next) {
		return errSpeedCooldown
	}
	ctx, cancel := context.WithTimeout(context.Background(), speedTimeout)
	s.cancel, s.state, s.message = cancel, "running", ""
	go func() {
		defer cancel()
		value, err := s.run(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cancel = nil
		s.next = time.Now().Add(speedCooldown)
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			s.state = "cancelled"
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			s.state, s.message = "failed", "Тест не завершился за 90 секунд."
		case errors.Is(err, errSpeedUnavailable):
			s.state, s.message = "failed", "LibreSpeed CLI недоступен. Проверьте путь и права запуска на сервере."
		case err != nil:
			s.state, s.message = "failed", "Не удалось измерить скорость. Проверьте соединение сервера с узлами LibreSpeed."
		default:
			value.At = time.Now().UTC()
			s.state, s.last = "done", &value
		}
	}()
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

type cappedOutput struct {
	buffer bytes.Buffer
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	if len(p) > (32<<10)-w.buffer.Len() {
		return 0, errors.New("oversized speed test output")
	}
	return w.buffer.Write(p)
}

func runLibreSpeed(ctx context.Context, binary string) (speedResult, error) {
	cmd := exec.CommandContext(ctx, binary, "--json", "--secure", "--no-icmp", "--duration", "8", "--timeout", "10")
	// Do not give the CLI the panel's credential environment.
	cmd.Env = []string{"LANG=C", "SystemRoot=" + os.Getenv("SystemRoot")}
	var out cappedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return speedResult{}, errSpeedUnavailable
		}
		return speedResult{}, err
	}
	return parseSpeedResult(out.buffer.Bytes())
}

func parseSpeedResult(raw []byte) (speedResult, error) {
	var rows []struct {
		Download *float64 `json:"download"`
		Upload   *float64 `json:"upload"`
		Ping     *float64 `json:"ping"`
		Jitter   *float64 `json:"jitter"`
		Received uint64   `json:"bytes_received"`
		Sent     uint64   `json:"bytes_sent"`
		Server   struct {
			Name string `json:"name"`
		} `json:"server"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 1 {
		return speedResult{}, errors.New("invalid speed test output")
	}
	row := rows[0]
	for _, metric := range []*float64{row.Download, row.Upload, row.Ping, row.Jitter} {
		if metric == nil || *metric < 0 {
			return speedResult{}, errors.New("incomplete speed test output")
		}
	}
	if row.Received == 0 || row.Sent == 0 {
		return speedResult{}, errors.New("speed test transfer failed")
	}
	server := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, row.Server.Name)
	name := []rune(strings.TrimSpace(server))
	return speedResult{Download: *row.Download, Upload: *row.Upload, Ping: *row.Ping, Jitter: *row.Jitter, Server: string(name[:min(len(name), 120)])}, nil
}

func (h *Handler) SetSpeedTest(test *SpeedTest) { h.speedTest = test }

func (h *Handler) SpeedTest(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.speedTest == nil {
			http.Error(w, "Тест скорости не настроен.", http.StatusServiceUnavailable)
			return
		}
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			switch err := h.speedTest.start(); err {
			case nil:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusAccepted)
			case errSpeedBusy:
				http.Error(w, "Тест уже выполняется.", http.StatusConflict)
				return
			case errSpeedCooldown:
				http.Error(w, "Подождите перед повторным запуском.", http.StatusTooManyRequests)
				return
			default:
				http.Error(w, "Тест скорости не настроен.", http.StatusServiceUnavailable)
				return
			}
		case http.MethodDelete:
			h.speedTest.stop()
		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, h.speedTest.status())
	}).ServeHTTP(w, r)
}
