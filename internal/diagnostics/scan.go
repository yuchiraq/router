package diagnostics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

type Port struct {
	IP        string `json:"ip"`
	Number    int    `json:"number"`
	State     string `json:"state"`
	Service   string `json:"service"`
	LatencyMS int64  `json:"latencyMS"`
}

type Finding struct {
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type Certificate struct {
	Valid    bool      `json:"valid"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"notAfter"`
	Protocol string    `json:"protocol"`
	Error    string    `json:"error,omitempty"`
}

type Web struct {
	URL         string            `json:"url"`
	IP          string            `json:"ip"`
	Status      int               `json:"status,omitempty"`
	Redirect    string            `json:"redirect,omitempty"`
	Error       string            `json:"error,omitempty"`
	Certificate *Certificate      `json:"certificate,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Findings    []Finding         `json:"findings"`
}

type Report struct {
	Host            string    `json:"host"`
	Addresses       []string  `json:"addresses"`
	TestedAddresses []string  `json:"testedAddresses"`
	Ports           []Port    `json:"ports"`
	Web             []Web     `json:"web"`
	StartedAt       time.Time `json:"startedAt"`
	FinishedAt      time.Time `json:"finishedAt"`
}

var services = map[int]string{21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS/TCP", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP Submission", 993: "IMAPS", 995: "POP3S", 1433: "MS SQL", 2375: "Docker API", 3000: "Web", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 9200: "Elasticsearch", 27017: "MongoDB"}

func Run(ctx context.Context, options Options) (*Report, error) {
	if err := Validate(options); err != nil {
		return nil, err
	}
	target, _ := parseTarget(options.Target)
	report := &Report{Host: target.host, StartedAt: time.Now().UTC(), Ports: []Port{}, Web: []Web{}}
	dns, cancel := context.WithTimeout(ctx, 5*time.Second)
	addresses, err := resolve(dns, target.host, lookup)
	cancel()
	if err != nil {
		return nil, err
	}
	for _, ip := range addresses {
		report.Addresses = append(report.Addresses, ip.String())
	}
	// Pin the validated addresses for every subsequent dial, including HTTP/TLS.
	addresses = addresses[:min(len(addresses), 4)]
	for _, ip := range addresses {
		report.TestedAddresses = append(report.TestedAddresses, ip.String())
	}
	if options.CheckPorts {
		ports, _ := ParsePorts(options.Ports)
		report.Ports = scanPorts(ctx, addresses, ports)
	}
	if options.CheckWeb {
		for _, ip := range addresses {
			if ctx.Err() != nil {
				break
			}
			if target.port != "" {
				report.Web = append(report.Web, checkWeb(ctx, target, ip, target.scheme, target.port))
			} else {
				report.Web = append(report.Web, checkWeb(ctx, target, ip, "https", "443"))
				report.Web = append(report.Web, checkWeb(ctx, target, ip, "http", "80"))
			}
		}
	}
	report.FinishedAt = time.Now().UTC()
	return report, ctx.Err()
}

func scanPorts(ctx context.Context, addresses []netip.Addr, ports []int) []Port {
	var mu sync.Mutex
	var wg sync.WaitGroup
	result := make([]Port, 0, len(addresses)*len(ports))
	sem := make(chan struct{}, 8)
loop:
	for _, ip := range addresses {
		for _, port := range ports {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				break loop
			}
			wg.Add(1)
			go func(ip netip.Addr, port int) {
				defer wg.Done()
				defer func() { <-sem }()
				start := time.Now()
				conn, err := (&net.Dialer{Timeout: 1200 * time.Millisecond}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
				state := portState(err)
				if conn != nil {
					_ = conn.Close()
				}
				row := Port{IP: ip.String(), Number: port, Service: services[port], State: state, LatencyMS: time.Since(start).Milliseconds()}
				mu.Lock()
				result = append(result, row)
				mu.Unlock()
			}(ip, port)
		}
	}
	wg.Wait()
	sort.Slice(result, func(i, j int) bool {
		if result[i].IP == result[j].IP {
			return result[i].Number < result[j].Number
		}
		return result[i].IP < result[j].IP
	})
	return result
}

func portState(err error) string {
	if err == nil {
		return "open"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "closed"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	return "unreachable"
}

func checkWeb(parent context.Context, target target, ip netip.Addr, scheme, port string) Web {
	host := target.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "443" && scheme == "https" || port != "80" && scheme == "http" {
		host = net.JoinHostPort(target.host, port)
	}
	u := (&url.URL{Scheme: scheme, Host: host, Path: "/"}).String()
	result := Web{URL: u, IP: ip.String(), Findings: []Finding{}}
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	pinned := net.JoinHostPort(ip.String(), port)
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", pinned)
	}
	if scheme == "https" {
		result.Certificate = inspectTLS(ctx, target.host, pinned)
		if result.Certificate.Error != "" {
			result.Findings = append(result.Findings, Finding{"warning", "Проверьте HTTPS", result.Certificate.Error})
		} else if time.Until(result.Certificate.NotAfter) < 30*24*time.Hour {
			result.Findings = append(result.Findings, Finding{"warning", "Сертификат скоро истекает", result.Certificate.NotAfter.Format(time.RFC3339)})
		}
	}
	transport := &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10, ResponseHeaderTimeout: 3 * time.Second, TLSHandshakeTimeout: 3 * time.Second, TLSClientConfig: &tls.Config{ServerName: target.host, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	request.Header.Set("User-Agent", "Router-by-Qoncept-Diagnostics/1.0")
	response, err := client.Do(request)
	if err != nil {
		result.Error = "HTTP-проверка не завершена: соединение, TLS или тайм-аут"
		return result
	}
	defer response.Body.Close()
	result.Status = response.StatusCode
	result.Headers = map[string]string{}
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "Server"} {
		if value := response.Header.Get(name); value != "" {
			result.Headers[name] = clip(value, 2048)
		}
	}
	result.Findings = append(result.Findings, headerFindings(response.Header, scheme)...)
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		if location, e := response.Location(); e == nil {
			location.User = nil
			location.RawQuery = ""
			location.Fragment = ""
			result.Redirect = clip(location.String(), 512)
			if scheme == "https" && location.Scheme == "http" {
				result.Findings = append(result.Findings, Finding{"warning", "Переход с HTTPS на HTTP", "Перенаправление убирает защиту TLS"})
			}
			if scheme == "http" && location.Scheme == "https" {
				result.Findings = append(result.Findings, Finding{"ok", "HTTP перенаправляет на HTTPS", "Адрес перехода не проверялся"})
			}
		}
	} else if scheme == "http" {
		result.Findings = append(result.Findings, Finding{"warning", "HTTP без перенаправления на HTTPS", "Ответ получен без шифрования"})
	}
	if response.StatusCode >= 400 {
		result.Findings = append(result.Findings, Finding{"info", "Страница вернула ошибку", fmt.Sprintf("HTTP %d: заголовки проверены только для этого ответа", response.StatusCode)})
	}
	for _, cookie := range response.Cookies() {
		if !cookie.Secure || !cookie.HttpOnly {
			result.Findings = append(result.Findings, Finding{"info", "Есть cookie без Secure или HttpOnly", "Не все cookie являются сеансовыми. Значения cookie не сохранялись"})
			break
		}
	}
	return result
}

func inspectTLS(ctx context.Context, host, pinned string) *Certificate {
	result := &Certificate{}
	// Capture certificate errors without sending HTTP over an unverified TLS channel.
	conn, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", pinned)
	if err != nil {
		result.Error = "TLS 1.2+ недоступен или рукопожатие не завершено"
		return result
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	result.Protocol = tls.VersionName(state.Version)
	if len(state.PeerCertificates) == 0 {
		result.Error = "Сервер не предоставил сертификат"
		return result
	}
	leaf := state.PeerCertificates[0]
	result.Issuer = clip(leaf.Issuer.String(), 256)
	result.NotAfter = leaf.NotAfter
	intermediate := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediate.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: intermediate})
	result.Valid = err == nil
	if err != nil {
		result.Error = "Сертификат не прошёл проверку имени, срока действия или доверенной цепочки"
	}
	return result
}

func headerFindings(h http.Header, scheme string) []Finding {
	var out []Finding
	if scheme == "https" {
		hsts := strings.ToLower(h.Get("Strict-Transport-Security"))
		good := false
		for _, part := range strings.Split(hsts, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && k == "max-age" {
				age, err := strconv.ParseUint(strings.Trim(v, "\""), 10, 64)
				good = err == nil && age > 0
			}
		}
		if !good {
			out = append(out, Finding{"warning", "HSTS не задан или отключён", "Проверьте Strict-Transport-Security и max-age"})
		}
	}
	csp := strings.ToLower(h.Get("Content-Security-Policy"))
	if csp == "" {
		out = append(out, Finding{"warning", "Нет Content-Security-Policy", "Оцените политику загрузки скриптов и других ресурсов"})
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		out = append(out, Finding{"warning", "Нет nosniff", "Задайте X-Content-Type-Options: nosniff"})
	}
	xfo := strings.ToUpper(h.Get("X-Frame-Options"))
	if !slices.Contains([]string{"DENY", "SAMEORIGIN"}, xfo) && !strings.Contains(csp, "frame-ancestors ") {
		out = append(out, Finding{"warning", "Нет явной защиты от встраивания", "Проверьте CSP frame-ancestors или X-Frame-Options"})
	}
	if h.Get("Referrer-Policy") == "" {
		out = append(out, Finding{"info", "Referrer-Policy не задан", "Браузер применит свою политику по умолчанию"})
	}
	if len(out) == 0 {
		out = append(out, Finding{"ok", "Базовые защитные заголовки присутствуют", "Содержимое политик и безопасность приложения требуют отдельного анализа"})
	}
	return out
}

func clip(value string, length int) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
	runes := []rune(value)
	return string(runes[:min(len(runes), length)])
}
