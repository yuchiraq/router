package stats

import (
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
	"router/internal/inventory"
)

const unknownCountryCode = "UN"

var countryDB atomic.Pointer[inventory.IPDB]

func SetIPDatabase(db *inventory.IPDB) { countryDB.Store(db) }

// Neither requests nor SSH activity should trigger third-party IP queries.
func CountryFromIP(ip string) string {
	info := countryDB.Load().Lookup(ip)
	if info.Kind == "local" {
		return "LOCAL"
	}
	return NormalizeCountry(info.CountryCode)
}

func CountryFromRequest(r *http.Request) string {
	if r == nil {
		return unknownCountryCode
	}
	if code := countryFromHeaders(r); code != "" {
		return NormalizeCountry(code)
	}
	return CountryFromIP(clientIP(r).String())
}
func countryFromHeaders(r *http.Request) string {
	for _, header := range []string{"CF-IPCountry", "X-Country-Code", "X-Country"} {
		value := strings.TrimSpace(r.Header.Get(header))
		if value != "" && value != "XX" && value != "T1" {
			return value
		}
	}
	return ""
}

func clientIP(r *http.Request) net.IP {
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff != "" {
		parts := strings.Split(xff, ",")
		for _, part := range parts {
			ip := net.ParseIP(strings.TrimSpace(part))
			if ip != nil {
				return ip
			}
		}
	}

	if xrip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); xrip != nil {
		return xrip
	}

	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip
		}
	}

	return net.ParseIP(strings.TrimSpace(r.RemoteAddr))
}

// NormalizeCountry normalizes country code for storage.
func NormalizeCountry(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return unknownCountryCode
	}
	return code
}

func countryName(code string) string {
	if code == "LOCAL" {
		return "Local network"
	}
	if code == unknownCountryCode {
		return "Unknown"
	}

	region, err := language.ParseRegion(code)
	if err != nil {
		return code
	}
	name := display.English.Regions().Name(region)
	if strings.TrimSpace(name) == "" {
		return code
	}
	return name
}

// GetCountryData returns request counts grouped by country.
func (s *Stats) GetCountryData() []map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows := make([]map[string]interface{}, 0, len(s.countryStats))
	for code, count := range s.countryStats {
		rows = append(rows, map[string]interface{}{
			"code":  code,
			"name":  countryName(code),
			"count": count,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		ci := rows[i]["count"].(int)
		cj := rows[j]["count"].(int)
		if ci == cj {
			ni := rows[i]["name"].(string)
			nj := rows[j]["name"].(string)
			return ni < nj
		}
		return ci > cj
	})

	return rows
}
