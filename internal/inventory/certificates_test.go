package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const certTestHost = "site.example.test"

var certTestNow = time.Date(2026, 12, 1, 15, 30, 0, 0, time.UTC)

func syntheticCertificate(t *testing.T, name string, start, end time.Time) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name, "private-san.test"},
		NotBefore: start, NotAfter: end,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeCacheFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReviewCertificatesDatesAndNames(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name, domain string
		start, end   time.Duration
		level        string
	}{
		{"current", certTestHost, 0, 60 * day, "ok"},
		{"wildcard", "*.example.test", -day, 14*day + time.Second, "ok"},
		{"renewal", certTestHost, -day, 14 * day, "medium"},
		{"urgent", certTestHost, -day, 3 * day, "high"},
		{"end", certTestHost, -day, 0, "high"},
		{"expired", certTestHost, -day, -time.Second, "high"},
		{"future", certTestHost, time.Second, 60 * day, "high"},
		{"other domain", "private-other.test", -day, 60 * day, "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			leaf := syntheticCertificate(t, tc.domain, certTestNow.Add(tc.start), certTestNow.Add(tc.end))
			// A deliberately unusable key preface must not be decoded.
			data := append([]byte("-----BEGIN EC PRIVATE KEY-----\nprivate-marker!\n-----END EC PRIVATE KEY-----\n"), leaf...)
			data = append(data, syntheticCertificate(t, "private-issuer.test", certTestNow, certTestNow.Add(day))...)
			writeCacheFile(t, dir, certTestHost, data)
			checks := ReviewCertificates(dir, certTestHost, certTestNow)
			if len(checks) != 1 {
				t.Fatal(checks)
			}
			c := checks[0]
			if c.ID != "tls.certificate" || c.Scope != "TLS" || c.Level != tc.level ||
				c.Title == "" || c.Evidence == "" || c.Verify == "" || (c.Fix == "") != (tc.level == "ok") {
				t.Fatal(c)
			}
			encoded, err := json.Marshal(c)
			if err != nil || bytes.Contains(encoded, []byte("private-")) || bytes.Contains(encoded, []byte("-----")) {
				t.Fatal("unexpected certificate material in check")
			}
			after, err := os.ReadFile(filepath.Join(dir, certTestHost))
			if err != nil || !bytes.Equal(data, after) {
				t.Fatal("cache file changed")
			}
		})
	}
}

func TestReviewCertificatesVariants(t *testing.T) {
	dir := t.TempDir()
	leaf := syntheticCertificate(t, certTestHost, certTestNow, certTestNow.Add(60*24*time.Hour))
	for _, name := range []string{"acme_account+key", "acme_account.key", certTestHost + "+token", certTestHost + ".bak"} {
		writeCacheFile(t, dir, name, leaf)
	}
	if got := ReviewCertificates(dir, certTestHost, certTestNow); len(got) != 1 || got[0].Level != "unknown" {
		t.Fatal(got)
	}
	writeCacheFile(t, dir, certTestHost+"+rsa", bytes.ReplaceAll(leaf, []byte("\n"), []byte("\r\n")))
	if got := ReviewCertificates(dir, certTestHost, certTestNow); len(got) != 1 || got[0].ID != "tls.certificate.rsa" || got[0].Level != "ok" {
		t.Fatal(got)
	}
	writeCacheFile(t, dir, certTestHost, syntheticCertificate(t, certTestHost, certTestNow, certTestNow.Add(time.Hour)))
	got := ReviewCertificates(dir, certTestHost, certTestNow)
	if len(got) != 2 || got[0].ID != "tls.certificate" || got[0].Level != "high" ||
		got[1].ID != "tls.certificate.rsa" || got[1].Scope != "TLS" || got[1].Level != "ok" {
		t.Fatal(got)
	}
}

func TestReviewCertificatesRejectsUnusableFiles(t *testing.T) {
	leaf := syntheticCertificate(t, certTestHost, certTestNow, certTestNow.Add(60*24*time.Hour))
	for name, data := range map[string][]byte{
		"key only":    []byte("-----BEGIN PRIVATE KEY-----\nprivate-key!\n-----END PRIVATE KEY-----\n"),
		"oversized":   append(leaf, make([]byte, maxCertificateFile)...),
		"malformed":   append([]byte("-----BEGIN CERTIFICATE-----\nbad!\n-----END CERTIFICATE-----\n"), leaf...),
		"truncated":   append([]byte("-----BEGIN CERTIFICATE-----\nbad!\n"), leaf...),
		"invalid DER": append([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), leaf...),
		"directory":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if data != nil {
				writeCacheFile(t, dir, certTestHost, data)
			} else if err := os.Mkdir(filepath.Join(dir, certTestHost), 0700); err != nil {
				t.Fatal(err)
			}
			got := ReviewCertificates(dir, certTestHost, certTestNow)
			if len(got) != 1 || got[0].Level != "unknown" || got[0].Fix == "" || got[0].Verify == "" {
				t.Fatal(got)
			}
		})
	}
}

func TestCertificateHost(t *testing.T) {
	for _, host := range []string{"", ".", "..", "localhost", "../good.test", `..\good.test`, "a..b",
		"acme_account+key", "acme_account.key", "good.test+rsa", "good.test+token", "good.test:443",
		"*.test", "good.test.", "GOOD.test", " good.test", "127.0.0.1", "::1", "домен.рф", "-a.test", "a-.test",
		strings.Repeat("x", 64) + ".test", strings.Repeat("xyz.", 63) + "ab"} {
		if certificateHost(host) {
			t.Errorf("accepted %q", host)
		}
	}
	for _, host := range []string{"a.b", "xn--d1acufc.xn--p1ai", "r-1.example.test", strings.Repeat("x", 63) + ".test"} {
		if !certificateHost(host) {
			t.Errorf("rejected %q", host)
		}
	}
}

func TestReviewCertificatesRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	leaf := syntheticCertificate(t, certTestHost, certTestNow, certTestNow.Add(60*24*time.Hour))
	writeCacheFile(t, dir, "other.test", leaf)
	if err := os.Symlink("other.test", filepath.Join(dir, certTestHost)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got := ReviewCertificates(dir, certTestHost, certTestNow); len(got) != 1 || got[0].Level != "unknown" {
		t.Fatal(got)
	}
	link := filepath.Join(t.TempDir(), "cache")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if got := ReviewCertificates(link, "other.test", certTestNow); len(got) != 1 || got[0].Level != "unknown" {
		t.Fatal(got)
	}
}

func TestEligibleCertificateFile(t *testing.T) {
	for _, mode := range []os.FileMode{os.ModeSymlink, os.ModeNamedPipe, os.ModeSocket, os.ModeDevice, os.ModeDir, os.ModeIrregular} {
		if eligibleCertificateFile(mode|0600, 2048) {
			t.Errorf("accepted non-regular file %v", mode)
		}
	}
	if eligibleCertificateFile(0600, 0) || eligibleCertificateFile(0600, maxCertificateFile+1) || !eligibleCertificateFile(0600, maxCertificateFile) {
		t.Fatal("incorrect cache file size limits")
	}
}

func TestReviewCertificatesUnavailable(t *testing.T) {
	dir := t.TempDir()
	writeCacheFile(t, dir, "acme_account.key", syntheticCertificate(t, certTestHost, certTestNow, certTestNow.Add(time.Hour)))
	for _, test := range []struct{ directory, host string }{
		{"", certTestHost},
		{filepath.Join(dir, "absent"), certTestHost},
		{dir, "acme_account.key"},
		{dir, "../private-identifier.example"},
	} {
		got := ReviewCertificates(test.directory, test.host, certTestNow)
		if len(got) != 1 || got[0].ID != "tls.certificate" || got[0].Level != "unknown" || got[0].Fix == "" || got[0].Verify == "" {
			t.Fatal(got)
		}
		encoded, err := json.Marshal(got)
		if err != nil || bytes.Contains(encoded, []byte("private-")) || bytes.Contains(encoded, []byte("acme_account")) {
			t.Fatal("unexpected file or domain data")
		}
	}
}
