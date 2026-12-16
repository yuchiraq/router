package inventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func nameFixture(t *testing.T, names []string, start, end time.Time, ca bool) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cn.example.co.uk"},
		NotBefore: start, NotAfter: end, DNSNames: names,
		EmailAddresses: []string{"private@example.co.uk"}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)},
		IsCA: ca, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLocalCertificateNamesScope(t *testing.T) {
	dir := t.TempDir()
	const route = "shop.example.co.uk"
	end := certTestNow.Add(time.Hour)
	data := nameFixture(t, []string{
		"SHOP.EXAMPLE.CO.UK", "shop.example.co.uk", "API.EXAMPLE.CO.UK.", "*.edge.example.co.uk",
		"example.co.uk", "outside.co.uk", "notexample.co.uk", "example.co.uk.other.test",
		"*.*.example.co.uk", "*bad.example.co.uk", "mail@example.co.uk", "192.0.2.1",
		"bad..example.co.uk", "a/.example.co.uk", "*.co.uk",
	}, certTestNow, end, false)
	// No issuer traversal, recursive SAN lookup or directory enumeration.
	data = append(data, nameFixture(t, []string{route, "issuer.example.co.uk"}, certTestNow, end, false)...)
	writeCacheFile(t, dir, route, data)
	writeCacheFile(t, dir, "api.example.co.uk", nameFixture(t, []string{"api.example.co.uk", "unlisted.example.co.uk"}, certTestNow, end, false))
	want := []CertificateName{
		{"*.edge.example.co.uk", route, end, true},
		{"api.example.co.uk", route, end, true},
		{"example.co.uk", route, end, true},
		{route, route, end, true},
	}
	got := LocalCertificateNames(dir, []string{route, route}, certTestNow)
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestLocalCertificateNamesVariants(t *testing.T) {
	dir := t.TempDir()
	const a, b = "a.one.github.io", "b.one.github.io"
	past, end, later := certTestNow.Add(-time.Hour), certTestNow.Add(time.Hour), certTestNow.Add(2*time.Hour)
	writeCacheFile(t, dir, a, nameFixture(t, []string{a, "old.one.github.io"}, past, certTestNow, false))
	writeCacheFile(t, dir, a+"+rsa", nameFixture(t, []string{a, "*.one.github.io", "two.github.io"}, certTestNow, end, false))
	writeCacheFile(t, dir, b, nameFixture(t, []string{"*.one.github.io", b}, end, later, false))
	writeCacheFile(t, dir, b+"+rsa", nameFixture(t, []string{"*.one.github.io", "two.github.io"}, past, end, false))
	want := []CertificateName{
		{"*.one.github.io", a, end, true},
		{"*.one.github.io", b, end, true},
		{a, a, end, true},
		{b, b, later, false},
		{"old.one.github.io", a, certTestNow, false},
	}
	got := LocalCertificateNames(dir, []string{b, a}, certTestNow)
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	writeCacheFile(t, dir, a, nameFixture(t, []string{a}, past, later, false))
	if rows := LocalCertificateNames(dir, []string{a}, certTestNow); len(rows) != 2 || rows[1].Until != later {
		t.Fatal(rows)
	}
}

func TestLocalCertificateNamesRejectsMismatches(t *testing.T) {
	dir := t.TempDir()
	end := certTestNow.Add(time.Hour)
	writeCacheFile(t, dir, certTestHost, syntheticCertificate(t, "other.example.test", certTestNow, end))
	writeCacheFile(t, dir, certTestHost+"+rsa", nameFixture(t, []string{certTestHost}, certTestNow, end, true))
	writeCacheFile(t, dir, "co.uk", syntheticCertificate(t, "co.uk", certTestNow, end))
	writeCacheFile(t, dir, "bad.example.test", []byte("not PEM"))
	writeCacheFile(t, dir, "large.example.test", append(syntheticCertificate(t, "large.example.test", certTestNow, end), make([]byte, maxCertificateFile)...))
	routes := []string{certTestHost, "co.uk", "bad.example.test", "large.example.test", "*.example.test", "acme_account.key", "../site.example.test", "192.0.2.1"}
	for _, path := range []string{"", dir, filepath.Join(dir, "absent")} {
		if got := LocalCertificateNames(path, routes, certTestNow); got == nil || len(got) != 0 {
			t.Fatal(got)
		}
	}
}

func TestLocalCertificateNamesLimits(t *testing.T) {
	dir := t.TempDir()
	const route = "a.b.test"
	names := []string{route}
	for i := range maxCertificateNames {
		names = append(names, fmt.Sprintf("n%d.b.test", i))
	}
	writeCacheFile(t, dir, route, nameFixture(t, names, certTestNow, certTestNow.Add(time.Hour), false))
	if got := LocalCertificateNames(dir, []string{route}, certTestNow); len(got) != maxCertificateNames {
		t.Fatalf("unexpected result size %d", len(got))
	}
	if got := LocalCertificateNames(dir, append(names[1:1+maxCertificateRoutes], route), certTestNow); len(got) != 0 {
		t.Fatalf("read a cache key after reaching the route limit")
	}
}

func TestLocalCertificateNamesRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	writeCacheFile(t, dir, "other.test", syntheticCertificate(t, certTestHost, certTestNow, certTestNow.Add(time.Hour)))
	if err := os.Symlink("other.test", filepath.Join(dir, certTestHost)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got := LocalCertificateNames(dir, []string{certTestHost}, certTestNow); len(got) != 0 {
		t.Fatal(got)
	}
}
