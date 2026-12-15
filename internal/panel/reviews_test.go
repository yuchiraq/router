package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"router/internal/inventory"
)

func testReviewRow(level string) reviewRow {
	return reviewRow{Check: inventory.Check{ID: "test", Scope: "Router", Title: "secret-title", Level: level}, Domain: "private.test", Source: "TLS"}
}

func TestReviewHistoryCountsOnlyConfirmedTransitions(t *testing.T) {
	for _, tc := range []struct {
		prev, current string
		fresh, fixed  int
	}{
		{"ok", "medium", 1, 0}, {"low", "ok", 0, 1}, {"unknown", "medium", 0, 0}, {"medium", "unknown", 0, 0},
		{"medium", "info", 0, 0}, {"medium", "high", 0, 0}, {"high", "", 0, 0},
	} {
		before := &reviewSnapshot{Rows: []reviewRow{testReviewRow(tc.prev)}}
		var current []reviewRow
		if tc.current != "" {
			current = append(current, testReviewRow(tc.current))
		}
		got := summarizeReview(current, before, time.Now(), true)
		if !got.Comparable || got.New != tc.fresh || got.Fixed != tc.fixed {
			t.Fatal(tc, got)
		}
	}
	one := &reviewSnapshot{Rows: []reviewRow{testReviewRow("high")}}
	mixed := []reviewRow{testReviewRow("ok"), testReviewRow("medium")}
	if got := summarizeReview(mixed, one, time.Now(), false); got.Fixed > 0 {
		t.Fatal("conflicting observation")
	}
}

func TestRecheckGuardsAndRetention(t *testing.T) {
	h := secureTestHandler(t)
	cookie := &http.Cookie{Name: "router_session", Value: h.createSession()}
	file := filepath.Join(t.TempDir(), "history.json")
	h.reviews = &reviewMonitor{historyFile: file, collect: func(time.Time) []reviewRow { return []reviewRow{testReviewRow("low")} }}
	call := func(method, origin, payload string, auth bool) int {
		r := httptest.NewRequest(method, "https://panel.test/diagnostics/recheck", strings.NewReader(payload))
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Origin", origin)
		if auth {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.DiagnosticsRecheck(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("caching allowed")
		}
		return w.Code
	}
	const here = "https://panel.test"
	if call("POST", here, "", false) != 401 || call("POST", "https://other.test", "", true) != 403 ||
		call("GET", here, "", true) != 405 || call("POST", here, "{}", true) != 400 ||
		call("POST", here, "", true) != 200 || call("POST", here, "", true) != 429 {
		t.Fatal("unexpected response")
	}
	snap := h.reviews.snapshot()
	if len(snap.History) != 1 || snap.History[0].Issues != 1 || snap.SaveError {
		t.Fatal(snap)
	}
	b, err := os.ReadFile(file)
	if err != nil || !json.Valid(b) || bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("secret")) {
		t.Fatal("non-aggregate history", err)
	}
	restored := &reviewMonitor{historyFile: file, collect: h.reviews.collect}
	restored.run(false)
	if history := restored.snapshot().History; len(history) != 2 || history[0].Comparable {
		t.Fatal(history)
	}
	if err := saveReviewHistory(file, make([]reviewTotals, reviewLimit)); err != nil {
		t.Fatal(err)
	}
	restored = &reviewMonitor{historyFile: file, collect: h.reviews.collect}
	restored.run(false)
	if len(restored.snapshot().History) != reviewLimit {
		t.Fatal("history limit")
	}
}

func TestReviewDoesNotOverlapOrBlockReaders(t *testing.T) {
	started, done := make(chan struct{}), make(chan struct{})
	m := &reviewMonitor{collect: func(time.Time) []reviewRow {
		close(started)
		<-done
		return []reviewRow{testReviewRow("ok")}
	}}
	finished := make(chan bool, 1)
	go func() { finished <- m.run(false) }()
	<-started
	if m.run(true) || m.snapshot() != nil {
		t.Fatal("overlapping or incomplete snapshot")
	}
	close(done)
	if !<-finished || m.snapshot() == nil {
		t.Fatal("no published review")
	}
}

func TestCheckPanelGuards(t *testing.T) {
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Cookie") != "" {
			t.Fatal("unexpected request")
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	if checkPanelGuards(SecurityHeaders(guard)).Level != "ok" {
		t.Fatal("missed standard protection")
	}
	if checkPanelGuards(guard).Level != "high" {
		t.Fatal("missing cache control")
	}
	if checkPanelGuards(SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))).Level != "high" {
		t.Fatal("unexpected success")
	}
}
