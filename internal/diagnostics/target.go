package diagnostics

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const DefaultPorts = "21,22,25,53,80,110,143,443,445,465,587,993,995,1433,2375,3000,3306,3389,5432,5900,6379,8080,8443,9200,27017"

type Options struct {
	Target     string `json:"target"`
	Ports      string `json:"ports"`
	CheckPorts bool   `json:"checkPorts"`
	CheckWeb   bool   `json:"checkWeb"`
	Authorized bool   `json:"authorized"`
}

type target struct {
	host   string
	port   string
	scheme string
}

func parseTarget(raw string) (target, error) {
	invalid := errors.New("Укажите один домен, публичный IP или HTTP(S)-адрес без пути и параметров")
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 || strings.ContainsAny(raw, "\\\r\n\t %") {
		return target{}, invalid
	}
	if ip, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		if !publicIP(ip) {
			return target{}, errors.New("Локальные, служебные и зарезервированные адреса запрещены")
		}
		return target{host: ip.Unmap().String()}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return target{}, invalid
	}
	host, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
	if err != nil || host == "" || len(host) > 253 {
		return target{}, invalid
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicIP(ip) {
			return target{}, errors.New("Локальные, служебные и зарезервированные адреса запрещены")
		}
		host = ip.Unmap().String()
	} else {
		if !strings.Contains(host, ".") {
			return target{}, invalid
		}
		for _, part := range strings.Split(host, ".") {
			if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
				return target{}, invalid
			}
			for _, c := range part {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return target{}, invalid
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return target{}, invalid
		}
	}
	return target{host: host, port: u.Port(), scheme: u.Scheme}, nil
}

func ParsePorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		raw = DefaultPorts
	}
	if len(raw) > 256 {
		return nil, errors.New("Не больше 32 TCP-портов, через запятую")
	}
	var result []int
	seen := map[int]bool{}
	for _, value := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("Порты должны быть числами от 1 до 65535, через запятую")
		}
		if !seen[n] {
			result = append(result, n)
			seen[n] = true
		}
	}
	if len(result) > 32 {
		return nil, errors.New("За один запуск можно проверить не больше 32 TCP-портов")
	}
	sort.Ints(result)
	return result, nil
}

func Validate(o Options) error {
	if !o.Authorized {
		return errors.New("Подтвердите право на проверку адреса")
	}
	if !o.CheckPorts && !o.CheckWeb {
		return errors.New("Выберите хотя бы один тип проверки")
	}
	if _, err := parseTarget(o.Target); err != nil {
		return err
	}
	if o.CheckPorts {
		_, err := ParsePorts(o.Ports)
		return err
	}
	return nil
}

var excluded = func() []netip.Prefix {
	values := []string{"0.0.0.0/8", "100.64.0.0/10", "168.63.129.16/32", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"}
	var out []netip.Prefix
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}()

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func resolve(ctx context.Context, host string, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicIP(ip) {
			return nil, errors.New("Адрес запрещён")
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("DNS не вернул адреса или не ответил вовремя")
	}
	seen := map[netip.Addr]bool{}
	var result []netip.Addr
	for _, ip := range addresses {
		if !publicIP(ip) {
			return nil, errors.New("DNS содержит локальный или служебный адрес. Проверка остановлена")
		}
		ip = ip.Unmap()
		if !seen[ip] {
			result = append(result, ip)
			seen[ip] = true
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Compare(result[j]) < 0 })
	return result, nil
}

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
