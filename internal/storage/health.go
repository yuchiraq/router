package storage

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"router/internal/inventory"
	"strings"
	"sync"
	"time"
)

const HealthInterval = 10 * time.Second

type ServiceOutage struct {
	Host   string
	Reason string
	At     time.Time
}

// Listeners run outside the store lock; delivery must not block proxy requests.
func (s *RuleStore) SetServiceDownListener(listener func(ServiceOutage)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onServiceDown = listener
}

func (s *RuleStore) serviceOutageLocked(host string, wasDown bool, rule *Rule) *ServiceOutage {
	if wasDown || !rule.ServiceDown || rule.Maintenance || s.MaintenanceMode || isPanelTarget(rule.Target, s.panelAddress) {
		return nil
	}
	return &ServiceOutage{Host: host, Reason: rule.HealthError, At: rule.HealthCheckedAt}
}

var healthClient = &http.Client{
	Timeout:       3 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
		MaxIdleConns:          16, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
	},
}

// ParseTarget accepts the original host:port format as well as HTTP(S) URLs.
func ParseTarget(target string) (*url.URL, error) {
	target = strings.TrimSpace(target)
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("Укажите адрес HTTP(S), например localhost:8099")
	}
	return u, nil
}

func (s *RuleStore) StartHealthChecks(ctx context.Context) {
	for {
		s.CheckServices(ctx)
		timer := time.NewTimer(HealthInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// A bounded pool probes without holding the rule lock during network I/O.
func (s *RuleStore) CheckServices(ctx context.Context) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	rules := s.All()
	jobs := make(chan *Rule)
	var wg sync.WaitGroup
	for i := 0; i < min(8, len(rules)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rule := range jobs {
				revision := rule.healthRevision
				err := probeService(ctx, rule)
				if ctx.Err() != nil {
					continue
				}
				s.applyHealth(rule, revision, err, time.Now())
			}
		}()
	}
	for _, rule := range rules {
		if ctx.Err() != nil {
			break
		}
		jobs <- rule
	}
	close(jobs)
	wg.Wait()
}

func probeService(ctx context.Context, rule *Rule) error {
	// rule is a private snapshot. Publish results only after the revision check.
	rule.ServiceHTML = nil
	u, err := ParseTarget(rule.Target)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("Некорректный адрес сервиса")
	}
	// Match the normal proxy Host behavior, including WorkService's trusted domain.
	if strings.EqualFold(rule.Host, "appworks.avayusstroi.by") {
		req.Host = "appworks.avayusstroi.by"
	}
	req.Header.Set("User-Agent", "Router-Healthcheck/1.0")
	req.Header.Set("Cache-Control", "no-cache")
	response, err := healthClient.Do(req)
	if err != nil {
		return fmt.Errorf("Нет ответа от сервиса")
	}
	defer response.Body.Close()
	// Read only a small part: a health check must not download a large response.
	body := io.LimitReader(response.Body, inventory.MarkupLimit)
	// Reuse the normal service check. A direct upstream response may not
	// have the public proxy's TLS headers, so omit HSTS for this source.
	if response.StatusCode == http.StatusOK && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery {
		media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err == nil && (media == "text/html" || media == "application/xhtml+xml") {
			for _, check := range inventory.ReviewHTML(response.Header) {
				if check.ID != "hsts" {
					rule.ServiceHTML = append(rule.ServiceHTML, check)
				}
			}
			// A partial read or unsupported encoding must not turn into a
			// finding. A body error does not change ordinary health status.
			prefix, readErr := io.ReadAll(body)
			charset := strings.ToLower(params["charset"])
			if readErr != nil || response.Header.Get("Content-Encoding") != "" ||
				(charset != "" && charset != "utf-8" && charset != "utf8" && charset != "us-ascii") {
				prefix = nil
			}
			rule.ServiceHTML = append(rule.ServiceHTML, inventory.ReviewMarkup(prefix)...)
			return nil
		}
	}
	_, _ = io.Copy(io.Discard, body)
	if response.StatusCode >= 500 {
		return fmt.Errorf("Сервис отвечает HTTP %d", response.StatusCode)
	}
	return nil // Login redirects, 401, 403 and 404 still prove the server is alive.
}

func (s *RuleStore) applyHealth(snapshot *Rule, revision uint64, err error, now time.Time) {
	s.mu.Lock()
	var event *ServiceOutage
	listener := s.onServiceDown
	defer func() {
		s.mu.Unlock()
		if event != nil && listener != nil {
			listener(*event)
		}
	}()
	current, ok := s.rules[snapshot.Host]
	if !ok || current.Target != snapshot.Target || current.healthGeneration != snapshot.healthGeneration || current.healthRevision != revision {
		return
	}
	current.HealthCheckedAt = now
	current.ServiceHTML = snapshot.ServiceHTML
	wasDown := current.ServiceDown
	if err != nil {
		current.healthFailures++
		current.healthSuccesses = 0
		current.HealthError = err.Error()
		if current.healthFailures >= 2 {
			current.ServiceDown = true
		}
	} else {
		current.healthFailures = 0
		current.healthSuccesses++
		current.HealthError = ""
		if current.healthSuccesses >= 2 {
			current.ServiceDown = false
		}
	}
	current.healthRevision++
	event = s.serviceOutageLocked(snapshot.Host, wasDown, current)
}

// Proxy transport failures take effect immediately; manual maintenance is untouched.
func (s *RuleStore) ReportServiceFailure(host, target string) {
	s.mu.Lock()
	var event *ServiceOutage
	listener := s.onServiceDown
	defer func() {
		s.mu.Unlock()
		if event != nil && listener != nil {
			listener(*event)
		}
	}()
	current, ok := s.rules[host]
	if !ok || current.Target != target {
		return
	}
	wasDown := current.ServiceDown
	current.ServiceDown = true
	current.healthFailures = 2
	current.healthSuccesses = 0
	current.ServiceHTML = nil
	current.HealthError = "Соединение с сервисом прервано"
	current.HealthCheckedAt = time.Now()
	current.healthRevision++
	event = s.serviceOutageLocked(host, wasDown, current)
}
