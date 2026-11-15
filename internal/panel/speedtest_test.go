package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

const libreSpeedFixture = `[{"download":125.72,"upload":45.33,"ping":12.34,"jitter":0.81,"bytes_received":13000,"bytes_sent":5000,"server":{"name":"Example","url":"https://example.com"},"client":{"ip":"192.0.2.23","org":"Private provider"},"share":"https://example.com/share"}]`

func TestSpeedResultParsing(t *testing.T) {
	result, err := parseSpeedResult([]byte(libreSpeedFixture))
	if err != nil || result.Download != 125.72 || result.Upload != 45.33 || result.Ping != 12.34 || result.Jitter != 0.81 || result.Server != "Example" {
		t.Fatalf("unexpected result: %+v, %v", result, err)
	}
	raw, _ := json.Marshal(result)
	for _, private := range []string{"192.0.2.23", "Private provider", "https://", "bytes_sent"} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatalf("unneeded field exposed: %s", raw)
		}
	}
	for _, invalid := range []string{"[]", "null", "{}", "broken json",
		strings.Replace(libreSpeedFixture, "13000", "0", 1),
		strings.Replace(libreSpeedFixture, "45.33", "null", 1),
		strings.Replace(libreSpeedFixture, "12.34", "-1", 1),
	} {
		if _, err := parseSpeedResult([]byte(invalid)); err == nil {
			t.Fatalf("accepted invalid output: %s", invalid)
		}
	}
	var output cappedOutput
	if _, err := io.Copy(&output, strings.NewReader(strings.Repeat("a", 33<<10))); err == nil || output.buffer.Len() > 32<<10 {
		t.Fatal("output limit bypassed")
	}
}

func TestSpeedTestAdminAndLifecycle(t *testing.T) {
	h := secureTestHandler(t)
	h.SetSpeedTest(NewSpeedTest(""))
	token := h.createSession()
	request := func(method, session, origin string, want int) speedStatus {
		t.Helper()
		r := httptest.NewRequest(method, "https://panel.test/stats/speedtest", nil)
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Origin", origin)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "router_session", Value: session})
		}
		w := httptest.NewRecorder()
		h.SpeedTest(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d, want %d: %s", method, w.Code, want, w.Body)
		}
		var status speedStatus
		if w.Code < 300 {
			if w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &status) != nil {
				t.Fatalf("invalid status response: %s", w.Body)
			}
		}
		return status
	}
	get := func() speedStatus { return request("GET", token, "", 200) }
	for _, method := range []string{"GET", "POST", "DELETE"} {
		request(method, "", "", 401)
	}
	if get().State != "disabled" {
		t.Fatal("expected disabled")
	}
	request("POST", token, "https://panel.test", 503)

	started := make(chan struct{})
	h.SetSpeedTest(&SpeedTest{state: "idle", run: func(ctx context.Context) (speedResult, error) {
		close(started)
		<-ctx.Done()
		return speedResult{}, ctx.Err()
	}})
	t.Cleanup(h.speedTest.stop)
	request("POST", token, "https://other.test", 403)
	request("POST", token, "", 403)
	request("PUT", token, "https://panel.test", 405)
	if got := request("POST", token, "https://panel.test", 202); got.State != "running" {
		t.Fatalf("unexpected start: %+v", got)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("test did not start")
	}
	request("POST", token, "https://panel.test", 409)
	request("DELETE", token, "https://other.test", 403)
	if get().State != "running" {
		t.Fatal("cross-site cancellation changed state")
	}
	request("DELETE", token, "https://panel.test", 200)
	final := awaitSpeedState(t, h.speedTest, "cancelled")
	if final.RetryIn <= 0 {
		t.Fatal("cooldown was not set")
	}
	request("POST", token, "https://panel.test", 429)
}

func TestSpeedTestPreservesLatestSuccess(t *testing.T) {
	s := &SpeedTest{run: func(context.Context) (speedResult, error) { return speedResult{Download: 87}, nil }}
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	first := awaitSpeedState(t, s, "done")
	if first.Last == nil || first.Last.Download != 87 || first.Last.At.IsZero() {
		t.Fatalf("invalid latest result: %+v", first)
	}
	s.mu.Lock()
	s.next = time.Time{}
	s.run = func(context.Context) (speedResult, error) {
		return speedResult{}, errors.New("private upstream details")
	}
	s.mu.Unlock()
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	final := awaitSpeedState(t, s, "failed")
	if final.Last != first.Last || strings.Contains(final.Error, "private") {
		t.Fatalf("latest result lost or raw error exposed: %+v", final)
	}
}

func TestSpeedTestMissingBinary(t *testing.T) {
	path := t.TempDir() + "/missing"
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	s := NewSpeedTest(path)
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	final := awaitSpeedState(t, s, "failed")
	if !strings.Contains(final.Error, "CLI") || strings.Contains(final.Error, path) {
		t.Fatalf("unexpected missing binary message: %s", final.Error)
	}
}

func awaitSpeedState(t *testing.T, s *SpeedTest, state string) speedStatus {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := s.status()
		if got.State == state {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("want state %s, got %+v", state, got)
		}
		time.Sleep(time.Millisecond)
	}
}
