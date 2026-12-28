package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type speedRunner func(context.Context) (speedResult, error)

type speedServer struct {
	ID         string `json:"id"`
	Provider   string `json:"provider"`
	Name       string `json:"name"`
	ManualOnly bool   `json:"manualOnly,omitempty"`
	run        speedRunner
}

// IDs are chosen on the server. No CLI switches, addresses or hosts supplied
// by the browser are forwarded to the process.
func speedServers(ookla, libre string) []speedServer {
	servers := []speedServer{}
	if filepath.IsAbs(ookla) {
		for _, node := range []struct {
			id   int
			name string
		}{
			{27486, "Минск · A1"}, {30453, "Минск · Белтелеком"}, {4426, "Минск · BYFLY"},
			{4268, "Минск · МТС"}, {3326, "Минск · FlyNet"}, {10323, "Минск · COSMOS TV"},
			{59280, "Минск · 1Net.BY"}, {39338, "Брест · BYFLY"}, {5657, "Гомель · Белтелеком"},
		} {
			id := strconv.Itoa(node.id)
			servers = append(servers, speedServer{ID: "ookla-" + id, Provider: "Speedtest · Ookla", Name: node.name, run: func(ctx context.Context) (speedResult, error) {
				data, err := runSpeedCLI(ctx, ookla, "--accept-license", "--accept-gdpr", "--server-id="+id, "--progress=no", "--format=json")
				if err != nil {
					return speedResult{}, err
				}
				return parseOokla(data, node.id)
			}})
		}
	}
	if filepath.IsAbs(libre) {
		servers = append(servers, speedServer{ID: "librespeed", Name: "Международный узел · автовыбор", Provider: "LibreSpeed", ManualOnly: true, run: func(ctx context.Context) (speedResult, error) { return runLibreSpeed(ctx, libre) }})
	}
	return servers
}

var speedLink = regexp.MustCompile(`^https://www\.speedtest\.net/result/(c/[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}|[0-9]{1,24})$`)

var errSpeedMismatch = errors.New("unexpected speed test destination")

func parseOokla(raw []byte, expected int) (speedResult, error) {
	type transfer struct {
		Bandwidth *float64
		Bytes     uint64
	}
	var row struct {
		Type             string
		Ping             struct{ Latency, Jitter *float64 }
		Download, Upload transfer
		PacketLoss       *float64
		Server           struct {
			ID      int
			Country string
		}
		Result struct {
			URL       string
			Persisted bool
		}
	}
	if json.Unmarshal(raw, &row) != nil || row.Type != "result" {
		return speedResult{}, errors.New("invalid Speedtest result")
	}
	if row.Server.ID != expected || row.Server.Country != "Belarus" {
		return speedResult{}, errSpeedMismatch
	}
	for _, v := range []*float64{row.Ping.Latency, row.Ping.Jitter, row.Download.Bandwidth, row.Upload.Bandwidth} {
		if v == nil || *v < 0 {
			return speedResult{}, errors.New("invalid Speedtest value")
		}
	}
	if row.Download.Bytes == 0 || row.Upload.Bytes == 0 || *row.Download.Bandwidth == 0 || *row.Upload.Bandwidth == 0 || row.PacketLoss != nil && (*row.PacketLoss < 0 || *row.PacketLoss > 100) {
		return speedResult{}, errors.New("invalid Speedtest transfer")
	}
	// Machine-readable Ookla output reports bytes/s, not bits/s.
	r := speedResult{Download: *row.Download.Bandwidth * 8e-6, Upload: *row.Upload.Bandwidth * 8e-6, Ping: *row.Ping.Latency, Jitter: *row.Ping.Jitter, Loss: row.PacketLoss, Received: row.Download.Bytes, Sent: row.Upload.Bytes}
	if row.Result.Persisted && speedLink.MatchString(row.Result.URL) {
		r.ResultURL = row.Result.URL
	}
	return r, nil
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
	raw, err := runSpeedCLI(ctx, binary, "--json", "--secure", "--no-icmp", "--duration", "8", "--timeout", "10")
	if err != nil {
		return speedResult{}, err
	}
	return parseSpeedResult(raw)
}

func runSpeedCLI(ctx context.Context, binary string, args ...string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "router-speed-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	// Do not give the CLI the panel's credential environment.
	cmd.Env = []string{"LANG=C", "HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "SystemRoot=" + os.Getenv("SystemRoot")}
	var out cappedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return nil, errSpeedUnavailable
		}
		return nil, err
	}
	return out.buffer.Bytes(), nil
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
	return speedResult{Received: row.Received, Sent: row.Sent, Download: *row.Download, Upload: *row.Upload, Ping: *row.Ping, Jitter: *row.Jitter, Server: string(name[:min(len(name), 120)])}, nil
}
