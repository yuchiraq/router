package inventory

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang/v2"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// IPInfo describes the network that announced an IP, not the person using it.
type IPInfo struct {
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	Org         string `json:"org"`
	ASN         uint   `json:"asn"`
	Kind        string `json:"kind"`
}

type IPDB struct {
	mu           sync.RWMutex
	country, asn *maxminddb.Reader
}

// OpenIPDB opens local DB-IP Lite files independently. The returned object is
// usable even with a partial installation. Replace mapped files atomically.
func OpenIPDB(dir string) (*IPDB, error) {
	open := func(name string) (*maxminddb.Reader, error) {
		path := filepath.Join(dir, name)
		file, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !file.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", name)
		}
		reader, err := maxminddb.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return reader, nil
	}
	country, cErr := open("country.mmdb")
	asn, aErr := open("asn.mmdb")
	return &IPDB{country: country, asn: asn}, errors.Join(cErr, aErr)
}

func (db *IPDB) Close() error {
	if db == nil {
		return nil
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	var err error
	if db.country != nil {
		err = db.country.Close()
		db.country = nil
	}
	if db.asn != nil {
		err = errors.Join(err, db.asn.Close())
		db.asn = nil
	}
	return err
}

// netip.IsGlobalUnicast also accepts documentation, shared and benchmarking
// space. Suppress attribution for special-purpose ranges and IPv6 aliases.
var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func ipKind(ip netip.Addr) string {
	if !ip.IsValid() || ip.Zone() != "" {
		return "invalid"
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return "local"
	}
	if !ip.IsGlobalUnicast() || ip.Is6() && !globalIPv6.Contains(ip) {
		return "reserved"
	}
	for _, network := range specialNetworks {
		if network.Contains(ip) {
			return "reserved"
		}
	}
	return "public"
}

// Lookup never resolves names or sends the address to another service.
func (db *IPDB) Lookup(raw string) IPInfo {
	ip, _ := netip.ParseAddr(strings.TrimSpace(raw))
	ip = ip.Unmap()
	info := IPInfo{Kind: ipKind(ip)}
	if info.Kind != "public" || db == nil {
		return info
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.country != nil {
		var record struct {
			Country struct {
				Code string `maxminddb:"iso_code,maxsize:2"`
			} `maxminddb:"country"`
		}
		if err := db.country.Lookup(ip).Decode(&record); err == nil && len(record.Country.Code) == 2 {
			if region, err := language.ParseRegion(record.Country.Code); err == nil && region.IsCountry() {
				info.CountryCode = region.String()
				info.Country = display.Russian.Regions().Name(region)
			}
		}
	}
	if db.asn != nil {
		var record struct {
			ASN uint32 `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization,maxsize:512"`
		}
		if err := db.asn.Lookup(ip).Decode(&record); err == nil {
			info.ASN = uint(record.ASN)
			info.Org = strings.Join(strings.Fields(record.Org), " ")
		}
	}
	return info
}
