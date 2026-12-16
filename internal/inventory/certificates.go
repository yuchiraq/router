package inventory

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxCertificateFile = 64 << 10

var certificateLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Only accept normalized DNS names from configured routes. This also excludes
// autocert account keys, challenge tokens, variant suffixes and path syntax.
func certificateHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || !filepath.IsLocal(host) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !certificateLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// ReviewCertificates checks the cached leaf's name and dates only. It never
// contacts the host, verifies public trust or asks autocert to issue a cert.
func ReviewCertificates(directory, host string, now time.Time) []Check {
	base := Check{ID: "tls.certificate", Scope: "TLS", Title: "Сертификат HTTPS в кэше Router",
		Fix:    "Сверьте домен маршрута, доступ Router к кэшу и журнал выпуска сертификатов ACME.",
		Verify: "Обновите карту и сравните имя и срок с сертификатом, который сайт отдаёт браузеру."}
	if !certificateHost(host) {
		base.Fix = "Сверьте доменное имя в настройках маршрута."
		return []Check{base.result("unknown", "Для проверки кэша требуется доменное имя.")}
	}

	root := openCertificateRoot(directory)
	if root == nil {
		return []Check{base.result("unknown", "Локальный кэш сертификатов недоступен.")}
	}
	defer root.Close()

	var checks []Check
	for _, suffix := range []string{"", "+rsa"} {
		c := base
		if suffix != "" {
			c.ID += ".rsa"
			c.Title += " (RSA)"
		}
		name := host + suffix
		if len(name) > 255 {
			continue
		}
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			checks = append(checks, c.result("unknown", "Файл сертификата в кэше недоступен."))
			continue
		}
		leaf := cachedLeaf(root, name, info)
		if leaf == nil {
			checks = append(checks, c.result("unknown", "Не удалось прочитать сертификат домена из кэша."))
			continue
		}
		checks = append(checks, reviewLeaf(c, leaf, host, now))
	}
	if len(checks) == 0 {
		return []Check{base.result("unknown", "В кэше Router нет сертификата для этого домена.")}
	}
	return checks
}

func openCertificateRoot(directory string) *os.Root {
	if directory == "" || strings.HasPrefix(filepath.VolumeName(directory), `\\`) {
		return nil
	}
	directory = filepath.Clean(directory)
	dir, err := os.Lstat(directory)
	if err != nil || !dir.IsDir() {
		return nil
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil
	}
	if opened, err := root.Stat("."); err != nil || !os.SameFile(dir, opened) {
		root.Close()
		return nil
	}
	return root
}

func eligibleCertificateFile(mode os.FileMode, size int64) bool {
	return mode.IsRegular() && size > 0 && size <= maxCertificateFile
}

func cachedLeaf(root *os.Root, name string, info os.FileInfo) *x509.Certificate {
	if !eligibleCertificateFile(info.Mode(), info.Size()) {
		return nil
	}
	file, err := root.Open(name)
	if err != nil {
		return nil
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !eligibleCertificateFile(opened.Mode(), opened.Size()) {
		return nil
	}

	// Skip autocert's private PEM preface without decoding it. Isolate the
	// first certificate so pem.Decode cannot skip a bad leaf for an issuer.
	scanner := bufio.NewScanner(io.LimitReader(file, maxCertificateFile))
	var cert []byte
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(cert) == 0 {
			if !bytes.Equal(line, []byte("-----BEGIN CERTIFICATE-----")) {
				continue
			}
		} else if bytes.HasPrefix(line, []byte("-----BEGIN ")) {
			return nil
		}
		cert = append(cert, line...)
		cert = append(cert, '\n')
		if bytes.Equal(line, []byte("-----END CERTIFICATE-----")) {
			block, _ := pem.Decode(cert)
			if block == nil || block.Type != "CERTIFICATE" {
				return nil
			}
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil
			}
			return leaf
		}
	}
	return nil
}

func reviewLeaf(c Check, leaf *x509.Certificate, host string, now time.Time) Check {
	const layout = "02.01.2006 15:04 UTC"
	end := leaf.NotAfter.UTC().Format(layout)
	remaining := leaf.NotAfter.Sub(now)
	c.Fix = "Проверьте DNS домена и ошибки автоматического продления ACME в журнале Router."
	switch {
	case leaf.VerifyHostname(host) != nil:
		c.Fix = "Сверьте имя маршрута и домены сертификата. Проверьте выпуск сертификата для нужного имени."
		return c.result("high", "Сертификат в кэше не подходит для имени маршрута.")
	case now.Before(leaf.NotBefore):
		c.Fix = "Сверьте системное время Router и дату начала действия сертификата."
		return c.result("high", "Сертификат начнёт действовать "+leaf.NotBefore.UTC().Format(layout)+".")
	case remaining <= 0:
		return c.result("high", "Срок действия сертификата истёк "+end+".")
	case remaining <= 3*24*time.Hour:
		return c.result("high", "До истечения осталось не более 3 суток. Срок действия до "+end+".")
	case remaining <= 14*24*time.Hour:
		return c.result("medium", "До истечения осталось не более 14 суток. Срок действия до "+end+".")
	default:
		return c.result("ok", "Имя совпадает, срок действия до "+end+". Цепочка доверия не проверялась.")
	}
}
