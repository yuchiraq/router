package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A one-node MMDB tree (24-bit pointers), covering the lower half of either
// address family. Real reader and decoder, no external database needed.
func writeIPFixture(t *testing.T, dir, name string, version byte, record string) {
	t.Helper()
	tree := "\x00\x00\x11\x00\x00\x01" + strings.Repeat("\x00", 16)
	metadata := "\xab\xcd\xefMaxMind.com\xe4" +
		"\x4anode_count\xc1\x01" +
		"\x4brecord_size\xa1\x18" +
		"\x4aip_version\xa1" + string([]byte{version}) +
		"\x5bbinary_format_major_version\xa1\x02"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(tree+record+metadata), 0600); err != nil {
		t.Fatal(err)
	}
}

const (
	fixtureCountry = "\xe1\x47country\xe1\x48iso_code\x42DE"
	fixtureASN     = "\xe2\x58autonomous_system_number\xc2\xfb\xf0" +
		"\x5d\x01autonomous_system_organization\x4aTest\n  Org"
)

func TestIPDBLookup(t *testing.T) {
	dir := t.TempDir()
	writeIPFixture(t, dir, "country.mmdb", 4, fixtureCountry)
	writeIPFixture(t, dir, "asn.mmdb", 4, fixtureASN)
	db, err := OpenIPDB(dir)
	defer db.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := IPInfo{Kind: "public", CountryCode: "DE", Country: "Германия", Org: "Test Org", ASN: 64496}
	for _, ip := range []string{"1.2.3.4", " ::ffff:1.2.3.4 "} {
		if result := db.Lookup(ip); result != want {
			t.Errorf("%s got %+v, want %+v", ip, result, want)
		}
	}
	for kind, ips := range map[string][]string{
		"invalid":  {"", "router.invalid", "10.0.0.1:22", "fe80::123%en0", "[::1]"},
		"local":    {"10.0.0.1", "127.0.0.1", "::1", "fc00::1", "fe80::1", "169.254.0.2", "::ffff:192.168.10.1"},
		"reserved": {"::", "0.1.1.1", "100.64.10.1", "192.0.2.5", "::ffff:203.0.113.1", "198.51.100.1", "198.18.1.1", "224.0.0.1", "255.255.255.255", "2001:db8::1", "2002::1", "3fff::1", "64:ff9b::1"},
		"public":   {"178.0.0.1", "2600::1"},
	} {
		for _, ip := range ips {
			if result := db.Lookup(ip); result != (IPInfo{Kind: kind}) {
				t.Errorf("%s got %+v, expected only %s", ip, result, kind)
			}
		}
	}
}

func TestIPDBPartial(t *testing.T) {
	for _, item := range []struct {
		name, record string
		want         IPInfo
	}{
		{"country.mmdb", fixtureCountry, IPInfo{Kind: "public", Country: "Германия", CountryCode: "DE"}},
		{"asn.mmdb", fixtureASN, IPInfo{Kind: "public", Org: "Test Org", ASN: 64496}},
	} {
		dir := t.TempDir()
		writeIPFixture(t, dir, item.name, 6, item.record)
		db, err := OpenIPDB(dir)
		defer db.Close()
		if err == nil {
			t.Fatal("missing database was not reported")
		}
		if got := db.Lookup("2600::1"); got != item.want {
			t.Errorf("%s got %+v, want %+v", item.name, got, item.want)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if got := db.Lookup("2600::1"); got != (IPInfo{Kind: "public"}) {
			t.Errorf("closed database produced %+v", got)
		}
	}
}

func TestIPDBUnavailable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "country.mmdb"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenIPDB(dir)
	if db == nil || err == nil {
		t.Fatalf("got %v, %v", db, err)
	}
	for _, reader := range []*IPDB{db, nil} {
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		if got := reader.Lookup("1.2.3.4"); got != (IPInfo{Kind: "public"}) {
			t.Fatalf("unexpected attribution %+v", got)
		}
		if got := reader.Lookup("10.0.0.1"); got != (IPInfo{Kind: "local"}) {
			t.Fatalf("unexpected attribution %+v", got)
		}
	}
}
