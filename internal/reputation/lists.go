// Package reputation matches observed client addresses against local snapshots
// of public threat feeds. No individual address is ever sent to a provider.
package reputation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
)

type Source struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Updated time.Time `json:"updated,omitzero"`
	Count   int       `json:"count"`
	State   string    `json:"state"`
}

type Hit struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Network string `json:"network"`
}

type feed struct {
	id, name, url string
	bits          int // 0 for exact addresses, otherwise CIDR address family
	interval, ttl time.Duration
}

// https://www.blocklist.de/en/export.html
// https://www.spamhaus.org/blocklists/do-not-route-or-peer/
// The three Blocklist.de feeds overlap. Each match is labelled by dataset.
var sources = [...]feed{
	{"blocklist", "Blocklist.de", "https://lists.blocklist.de/lists/all.txt", 0, time.Hour, 24 * time.Hour},
	{"blocklist-ssh", "Blocklist.de SSH", "https://lists.blocklist.de/lists/ssh.txt", 0, time.Hour, 24 * time.Hour},
	{"blocklist-apache", "Blocklist.de Apache", "https://lists.blocklist.de/lists/apache.txt", 0, time.Hour, 24 * time.Hour},
	{"drop-v4", "Spamhaus DROP IPv4", "https://www.spamhaus.org/drop/drop_v4.json", 32, 12 * time.Hour, 72 * time.Hour},
	{"drop-v6", "Spamhaus DROP IPv6", "https://www.spamhaus.org/drop/drop_v6.json", 128, 12 * time.Hour, 72 * time.Hour},
}

const maxSize = 8 << 20

var invalid = errors.New("invalid reputation feed")

// Each index is immutable after publication. Only the distinct prefix lengths
// present in the feed need to be tried, most specific first.
type index struct {
	ips      map[netip.Addr]struct{}
	networks map[netip.Prefix]struct{}
	lengths  []int
}

func parse(f feed, raw []byte) (*index, error) {
	if len(raw) == 0 || len(raw) > maxSize {
		return nil, invalid
	}
	d := &index{ips: make(map[netip.Addr]struct{}), networks: make(map[netip.Prefix]struct{})}
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 4096), 4096)
	end := false
	count := 0
	for s.Scan() {
		line := bytes.TrimSpace(s.Bytes())
		if len(line) == 0 {
			continue
		}
		if end || count > 250000 {
			return nil, invalid
		}
		if f.bits == 0 {
			a, err := netip.ParseAddr(string(line))
			if err != nil || a.Zone() != "" {
				return nil, invalid
			}
			a = a.Unmap()
			if a.IsGlobalUnicast() && !a.IsPrivate() {
				d.ips[a] = struct{}{}
			}
		} else {
			var row struct {
				CIDR    string      `json:"cidr"`
				Records json.Number `json:"records"`
			}
			if json.Unmarshal(line, &row) != nil {
				return nil, invalid
			}
			if row.CIDR == "" {
				n, err := row.Records.Int64()
				if err != nil || n != int64(count) {
					return nil, invalid
				}
				end = true
				continue
			}
			p, err := netip.ParsePrefix(row.CIDR)
			if err != nil || p.Addr().BitLen() != f.bits || p.Addr().Is4In6() || p.Bits() < 8 || p != p.Masked() {
				return nil, invalid
			}
			d.networks[p] = struct{}{}
			if !slices.Contains(d.lengths, p.Bits()) {
				d.lengths = append(d.lengths, p.Bits())
			}
		}
		count++
	}
	if s.Err() != nil || (f.bits != 0 && !end) || len(d.networks)+len(d.ips) == 0 {
		return nil, invalid
	}
	slices.Sort(d.lengths)
	slices.Reverse(d.lengths)
	return d, nil
}

type snapshot struct {
	data             *index
	updated, attempt time.Time
	failed           bool
}

type Lists struct {
	dir     string
	client  *http.Client
	mu      sync.RWMutex
	entries [len(sources)]snapshot
}

// New restores valid snapshots synchronously. An unsafe or unwritable cache
// never triggers repeated downloads on process restarts.
func New(dir string) *Lists {
	l := &Lists{dir: dir, client: &http.Client{
		Timeout:       20 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	err := os.MkdirAll(dir, 0700)
	info, statErr := os.Lstat(dir)
	if err != nil || statErr != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		l.dir = ""
		for i := range l.entries {
			l.entries[i].failed = true
		}
		return l
	}
	for i, f := range sources {
		e := &l.entries[i]
		path := filepath.Join(dir, f.id)
		if st, err := os.Lstat(path + ".attempt"); err == nil && st.Mode().IsRegular() {
			e.attempt = st.ModTime().UTC()
			e.failed = true
		}
		st, err := os.Lstat(path + ".cache")
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxSize+sha256.Size || st.ModTime().After(time.Now()) {
			continue
		}
		raw, err := os.ReadFile(path + ".cache")
		if err != nil || len(raw) <= sha256.Size {
			continue
		}
		body := raw[sha256.Size:]
		hash := sha256.Sum256(body)
		if !bytes.Equal(raw[:sha256.Size], hash[:]) {
			continue
		}
		d, err := parse(f, body)
		if err != nil {
			continue
		}
		e.data = d
		e.updated = st.ModTime().UTC()
		e.failed = e.attempt.After(e.updated)
	}
	return l
}

// Downloads and parsing take place outside the read lock, independently for
// each source. A failed refresh leaves the previous complete snapshot intact.
func (l *Lists) Run(ctx context.Context) {
	if l == nil || l.dir == "" {
		return
	}
	var group sync.WaitGroup
	for i := range sources {
		group.Go(func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for ctx.Err() == nil {
				l.refresh(ctx, i)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
	}
	group.Wait()
}

func (l *Lists) refresh(ctx context.Context, i int) {
	f := sources[i]
	now := time.Now().UTC()
	l.mu.Lock()
	e := &l.entries[i]
	// Persist attempt times even on HTTP failure. DROP must not be fetched
	// more than once an hour, including after a service restart.
	if now.Sub(e.updated) < f.interval || now.Sub(e.attempt) < time.Hour {
		l.mu.Unlock()
		return
	}
	e.attempt = now
	l.mu.Unlock()

	d, err := l.download(ctx, f)
	l.mu.Lock()
	defer l.mu.Unlock()
	e.failed = err != nil
	if err == nil {
		e.data = d
		e.updated = time.Now().UTC()
	}
}

func (l *Lists) download(ctx context.Context, f feed) (*index, error) {
	path := filepath.Join(l.dir, f.id)
	if err := replace(path+".attempt", nil); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxSize {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	d, err := parse(f, raw)
	if err != nil {
		return nil, err
	}
	// Preserve the entire original document including the Spamhaus copyright,
	// terms and date. The checksum also detects a truncated cached address list.
	hash := sha256.Sum256(raw)
	if err = replace(path+".cache", append(hash[:], raw...)); err != nil {
		return nil, err
	}
	return d, nil
}

func replace(name string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(name), ".feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), name)
}

func (l *Lists) Status() []Source {
	result := []Source{}
	if l == nil {
		return result
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for i, f := range sources {
		e := l.entries[i]
		s := Source{ID: f.id, Name: f.name, Updated: e.updated, State: "loading"}
		if e.data != nil {
			s.Count = len(e.data.ips) + len(e.data.networks)
		}
		switch {
		case e.data != nil && time.Since(e.updated) >= f.ttl:
			s.State = "stale"
		case e.failed:
			s.State = "error"
		case e.data != nil:
			s.State = "ready"
		}
		result = append(result, s)
	}
	return result
}

func (l *Lists) Lookup(ip string) []Hit {
	a, err := netip.ParseAddr(ip)
	if l == nil || err != nil || a.Zone() != "" {
		return nil
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	var hits []Hit
	for i, f := range sources {
		e := l.entries[i]
		if e.data == nil || time.Since(e.updated) >= f.ttl {
			continue
		}
		if f.bits == 0 {
			if _, ok := e.data.ips[a]; ok {
				hits = append(hits, Hit{f.id, f.name, ""})
			}
		} else if f.bits == a.BitLen() {
			for _, bits := range e.data.lengths {
				p := netip.PrefixFrom(a, bits).Masked()
				if _, ok := e.data.networks[p]; ok {
					hits = append(hits, Hit{f.id, f.name, p.String()})
					break
				}
			}
		}
	}
	return hits
}
