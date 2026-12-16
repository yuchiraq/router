package reputation

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (rt roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

const sampleV4 = `{"cidr":"192.0.2.0/24","sblid":"SBL1","rir":"example"}
{"cidr":"192.0.2.128/25"}
{"records":2,"copyright":"example attribution","terms":"example terms"}
`
const sampleV6 = `{"cidr":"2001:db8:aa00::/40"}
{"records":"1"}`

func TestLocalMatchesAndCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	l := New(dir)
	if got := l.Status(); len(got) != 5 || got[0].State != "loading" {
		t.Fatal(got)
	}
	var count int
	l.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		count++
		if req.Method != "GET" || req.Body != nil || req.URL.Scheme != "https" || req.URL.RawQuery != "" || req.URL.User != nil || req.URL.String() != sources[count-1].url {
			t.Fatalf("invalid request %v", req.URL)
		}
		switch req.URL.Path {
		case "/lists/all.txt":
			return response(200, "192.0.2.241\n::ffff:192.0.2.241\n2001:db8:abcd::1\n10.0.0.1\n"), nil
		case "/lists/ssh.txt":
			return response(200, "192.0.2.241\n"), nil
		case "/lists/apache.txt":
			return response(200, "192.0.2.233\r\n"), nil
		case "/drop/drop_v4.json":
			return response(200, sampleV4), nil
		case "/drop/drop_v6.json":
			return response(200, sampleV6), nil
		}
		t.Fatalf("unapproved endpoint %v", req.URL)
		return nil, nil
	})
	for i := range sources {
		l.refresh(t.Context(), i)
	}
	check := func(s *Lists) {
		for _, src := range s.Status() {
			if src.State != "ready" || src.Updated.IsZero() || src.Count == 0 {
				t.Fatal(src)
			}
		}
		if s.Status()[0].Count != 2 {
			t.Fatal("failed to deduplicate or reject private IP")
		}
		if h := s.Lookup("::ffff:192.0.2.241"); len(h) != 3 || h[0].Network != "" || h[1].ID != "blocklist-ssh" || h[2].Network != "192.0.2.128/25" {
			t.Fatal(h)
		}
		if h := s.Lookup("192.0.2.18"); len(h) != 1 || h[0].Network != "192.0.2.0/24" {
			t.Fatal(h)
		}
		if h := s.Lookup("2001:db8:aaff::1"); len(h) != 1 || h[0].ID != "drop-v6" {
			t.Fatal(h)
		}
		if h := s.Lookup("2001:db8:abcd::1"); len(h) != 1 || h[0].ID != "blocklist" {
			t.Fatal(h)
		}
		for _, ip := range []string{"192.0.3.2", "2001:db8:ab00::", "2001:db8:abcd::1%lo", "192.0.2.241:443", "10.0.0.1", "127.0.0.1", "invalid", ""} {
			if h := s.Lookup(ip); len(h) > 0 {
				t.Fatalf("unexpected match for %q: %+v", ip, h)
			}
		}
		encoded, err := json.Marshal(s.Status())
		if err != nil || strings.Contains(string(encoded), "192.0.2.") {
			t.Fatal("status disclosed raw records")
		}
	}
	check(l)
	cached := New(dir)
	cached.client.Transport = l.client.Transport
	check(cached)
	for i := range sources {
		cached.refresh(t.Context(), i)
	}
	if count != len(sources) {
		t.Fatal("restart or local matching triggered network call")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "drop-v4.cache"))
	if err != nil || !strings.HasSuffix(string(raw), sampleV4) {
		t.Fatal("missing source terms", err)
	}
}

func TestRejectInvalid(t *testing.T) {
	for _, tc := range []struct {
		source int
		body   string
	}{
		{0, ""}, {0, "<html></html>"}, {0, "192.0.2.1\ninvalid\n"}, {0, "192.0.2.1%zone"}, {0, "192.0.2.0/24"}, {0, "127.0.0.1"}, {0, strings.Repeat("x", maxSize+1)},
		{3, "{}"}, {3, `{"cidr":"192.0.2.0/24"}`}, {3, sampleV6}, {4, sampleV4},
		{3, sampleV4 + "{}"}, {3, strings.Replace(sampleV4, "/24", "/0", 1)}, {3, strings.Replace(sampleV4, "/24", "/bad", 1)},
		{3, strings.Replace(sampleV4, `"records":2`, `"records":15`, 1)},
	} {
		if _, err := parse(sources[tc.source], []byte(tc.body)); err == nil {
			t.Fatalf("accepted %.80q", tc.body)
		}
	}
}

func TestFailureStalenessAndThrottle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	l := New(dir)
	requests := 0
	l.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		requests++
		switch requests {
		case 1:
			return response(200, "198.51.100.1\n"), nil
		case 2:
			res := response(302, "")
			res.Header.Set("Location", "https://never.invalid/address")
			return res, nil
		default:
			t.Fatalf("unexpected fetch %v", req.URL)
		}
		return nil, nil
	})
	l.refresh(t.Context(), 0)
	old := time.Now().UTC().Add(-2 * time.Hour)
	for _, suffix := range []string{".attempt", ".cache"} {
		if err := os.Chtimes(filepath.Join(dir, "blocklist"+suffix), old, old); err != nil {
			t.Fatal(err)
		}
	}
	prior := l
	l = New(dir)
	l.client.Transport = prior.client.Transport
	l.refresh(t.Context(), 0)
	if requests != 2 || l.Status()[0].State != "error" || len(l.Lookup("198.51.100.1")) != 1 {
		t.Fatal(l.Status())
	}
	l = New(dir)
	l.client.Transport = prior.client.Transport
	l.refresh(t.Context(), 0)
	if requests != 2 || l.Status()[0].State != "error" || len(l.Lookup("198.51.100.1")) != 1 {
		t.Fatal("restart did not preserve failed attempt")
	}
	path := filepath.Join(dir, "blocklist.cache")
	old = old.Add(-24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	l = New(dir)
	if l.Status()[0].State != "stale" || len(l.Lookup("198.51.100.1")) != 0 {
		t.Fatal("expired data was trusted")
	}
	if err := os.Truncate(path, 34); err != nil {
		t.Fatal(err)
	}
	l = New(dir)
	if l.Status()[0].Count > 0 || len(l.Lookup("198.51.100.1")) != 0 {
		t.Fatal("truncated file loaded")
	}
}

func TestRunCancellationAndConcurrentRead(t *testing.T) {
	l := New(filepath.Join(t.TempDir(), "data"))
	var started sync.WaitGroup
	started.Add(len(sources))
	var calls atomic.Int32
	l.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		started.Done()
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	running := make(chan struct{})
	go func() { started.Wait(); close(running) }()
	select {
	case <-running:
	case <-ctx.Done():
		t.Fatal("missing feed fetch")
	}
	if len(l.Lookup("192.0.2.241")) != 0 || len(l.Status()) != len(sources) {
		t.Fatal("unexpected data during refresh")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("did not stop active downloads")
	}
	if int(calls.Load()) != len(sources) {
		t.Fatal("unexpected call count")
	}
}
