package inventory

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	maxCertificateRoutes = 256
	maxCertificateNames  = 2048
)

// CertificateName is evidence from one route's cached leaf. Valid describes
// its dates only. A SAN does not prove DNS, public trust or reachability.
type CertificateName struct {
	Name  string    `json:"name"`
	Route string    `json:"route"`
	Until time.Time `json:"until"`
	Valid bool      `json:"valid"`
}

// LocalCertificateNames only opens the two known cache keys of a configured
// route. A name from a certificate never becomes a filename or lookup target.
func LocalCertificateNames(directory string, routes []string, now time.Time) []CertificateName {
	result := []CertificateName{}
	if len(routes) == 0 {
		return result
	}
	root := openCertificateRoot(directory)
	if root == nil {
		return result
	}
	defer root.Close()

	seen := make(map[string]bool)
	for _, route := range routes {
		if len(seen) >= maxCertificateRoutes || len(result) >= maxCertificateNames {
			break
		}
		if seen[route] || !certificateHost(route) {
			continue
		}
		zone, err := publicsuffix.EffectiveTLDPlusOne(route)
		if err != nil {
			continue
		}
		seen[route] = true
		byName := make(map[string]int)
		for _, suffix := range []string{"", "+rsa"} {
			key := route + suffix
			if len(key) > 255 {
				continue
			}
			info, err := root.Lstat(key)
			if err != nil {
				continue
			}
			leaf := cachedLeaf(root, key, info)
			if leaf == nil || leaf.IsCA || leaf.VerifyHostname(route) != nil {
				continue
			}
			valid := !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
			for _, raw := range leaf.DNSNames {
				name := strings.ToLower(strings.TrimSuffix(raw, "."))
				// Keep wildcard patterns literal. Compare registrable domains
				// independently, including private suffixes such as github.io.
				host := strings.TrimPrefix(name, "*.")
				if len(name) > 253 || !certificateHost(host) {
					continue
				}
				if parent, err := publicsuffix.EffectiveTLDPlusOne(host); err != nil || parent != zone {
					continue
				}
				row := CertificateName{Name: name, Route: route, Until: leaf.NotAfter.UTC(), Valid: valid}
				if i, ok := byName[name]; ok {
					// Prefer a currently valid variant, then the later expiry.
					prev := result[i]
					if (row.Valid && !prev.Valid) || (row.Valid == prev.Valid && row.Until.After(prev.Until)) {
						result[i] = row
					}
				} else if len(result) < maxCertificateNames {
					byName[name] = len(result)
					result = append(result, row)
				}
			}
		}
	}
	slices.SortFunc(result, func(a, b CertificateName) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Route, b.Route))
	})
	return result
}
