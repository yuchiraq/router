package inventory

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Package describes a locally installed package. It does not imply a running
// process, a listening socket or the version of any remote service.
type Package struct {
	Name       string `json:"name"`
	Product    string `json:"product"`
	Installed  string `json:"installed"`
	Candidate  string `json:"candidate"`
	Status     string `json:"status"`
	Difference string `json:"difference"`
}

var serverPackages = map[string]string{
	"openssh-server": "OpenSSH", "dropbear": "Dropbear", "dropbear-bin": "Dropbear",
	"nginx": "nginx", "nginx-core": "nginx", "nginx-full": "nginx", "nginx-light": "nginx", "nginx-extras": "nginx",
	"apache2": "Apache HTTP Server", "apache2-bin": "Apache HTTP Server", "caddy": "Caddy", "lighttpd": "lighttpd",
	"haproxy": "HAProxy", "traefik": "Traefik", "squid": "Squid", "varnish": "Varnish",
	"mysql-server": "MySQL", "mysql-server-core": "MySQL", "mysql-community-server": "MySQL", "mysql-community-server-core": "MySQL",
	"mariadb-server": "MariaDB", "mariadb-server-core": "MariaDB",
	"redis-server": "Redis", "redis-tools": "Redis", "valkey-server": "Valkey", "valkey-tools": "Valkey", "memcached": "Memcached",
	"mongodb-org-server": "MongoDB", "rabbitmq-server": "RabbitMQ", "mosquitto": "Mosquitto",
	"bind9": "BIND", "unbound": "Unbound", "dnsmasq": "dnsmasq", "dnsmasq-base": "dnsmasq",
	"postfix": "Postfix", "dovecot-core": "Dovecot", "vsftpd": "vsftpd",
}

var (
	versionedServer = regexp.MustCompile(`^(postgresql|mysql-server|mysql-server-core|mariadb-server|mariadb-server-core)-[0-9]{1,3}(\.[0-9]{1,3})?$`)
	packageArch     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	packageVersion  = regexp.MustCompile(`^[0-9][0-9A-Za-z.+:~-]{0,255}$`)
)

func serverProduct(name string) string {
	base, arch, qualified := strings.Cut(name, ":")
	if qualified && !packageArch.MatchString(arch) {
		return ""
	}
	if match := versionedServer.FindStringSubmatch(base); match != nil {
		if match[1] == "postgresql" {
			return "PostgreSQL"
		}
		base = match[1]
	}
	return serverPackages[base]
}

type packageQuery func(context.Context, string, ...string) (string, error)

type packageOutput struct{ body strings.Builder }

func (b *packageOutput) Write(p []byte) (int, error) {
	if b.body.Len()+len(p) > 4<<20 {
		return 0, errors.New("package query output limit exceeded")
	}
	return b.body.Write(p)
}

func runPackageQuery(ctx context.Context, binary string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/"+binary, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	cmd.WaitDelay = time.Second
	var out packageOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.body.String(), nil
}

// LocalPackages reads dpkg and the local APT indexes without refreshing them.
// "current" means the installed version is the indexed APT candidate.
func LocalPackages(ctx context.Context) ([]Package, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("local Debian package inventory unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return localPackages(ctx, runPackageQuery)
}

func localPackages(ctx context.Context, run packageQuery) ([]Package, error) {
	list, err := run(ctx, "dpkg-query", "-W", `-f=${binary:Package}\t${db:Status-Status}\t${Version}\n`)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.New("could not read local dpkg inventory")
	}
	packages := []Package{}
	// Keep any cache generation in memory, even if running as a privileged user.
	args := []string{"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy"}
	for line := range strings.SplitSeq(list, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || fields[1] != "installed" || !packageVersion.MatchString(fields[2]) {
			continue
		}
		product := serverProduct(fields[0])
		if product == "" {
			continue
		}
		if len(packages) == 256 {
			return nil, errors.New("too many installed server packages")
		}
		packages = append(packages, Package{Name: fields[0], Product: product, Installed: fields[2],
			Status: "unknown", Difference: "Нет данных о кандидате в локальных индексах APT."})
		args = append(args, fields[0])
	}
	if len(packages) == 0 {
		return packages, nil
	}
	policy, err := run(ctx, "apt-cache", args...)
	if err != nil {
		return packages, ctx.Err() // dpkg is still useful on hosts without APT.
	}
	candidates := indexedCandidates(policy)
	for i := range packages {
		p := &packages[i]
		candidate, found := candidates[p.Name]
		if !found || candidate.installed != p.Installed {
			continue
		}
		p.Candidate = candidate.version
		if p.Candidate == p.Installed {
			p.Status, p.Difference = "current", "Версия совпадает с кандидатом в локальных индексах APT."
			continue
		}
		// Respect Debian epochs, revisions and prereleases. A downgrade pin
		// or a failed comparison must never be shown as an available update.
		if _, err := run(ctx, "dpkg", "--compare-versions", p.Installed, "lt", p.Candidate); err == nil {
			p.Status, p.Difference = "update", packageDifference(p.Installed, p.Candidate)
		} else {
			p.Difference = "Кандидат APT отличается. Наличие более новой версии не подтверждено."
		}
	}
	return packages, ctx.Err()
}

type aptCandidate struct {
	installed, version string
}

// APT can report the installed version as its own candidate using only the
// dpkg status file. Require a Packages index under the candidate's own row.
func indexedCandidates(policy string) map[string]aptCandidate {
	result := make(map[string]aptCandidate)
	var name string
	var c aptCandidate
	var atCandidate bool
	for line := range strings.SplitSeq(policy, "\n") {
		if len(line) == 0 {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, c, atCandidate = strings.TrimSuffix(line, ":"), aptCandidate{}, false
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "*** "))
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Installed:":
			c.installed = fields[1]
		case "Candidate:":
			c.version = fields[1]
		default:
			if _, err := strconv.Atoi(fields[1]); err == nil {
				atCandidate = fields[0] == c.version && packageVersion.MatchString(c.version)
			} else if atCandidate && fields[len(fields)-1] == "Packages" {
				result[name] = c
			}
		}
	}
	return result
}

// The numeric suffix delta is not a count of releases or missed patches.
func packageDifference(from, to string) string {
	label := "Версия программы"
	epochFrom, _, hasFrom := strings.Cut(from, ":")
	epochTo, _, hasTo := strings.Cut(to, ":")
	if hasFrom != hasTo || (hasFrom && epochFrom != epochTo) {
		label = "Версия пакета с изменением эпохи"
	} else if i := strings.LastIndexByte(from, '-'); i >= 0 && strings.LastIndexByte(to, '-') == i && from[:i] == to[:i] {
		label = "Редакция пакета"
	}
	diff := label + " " + from + " → " + to
	left, right := strings.TrimRight(from, "0123456789"), strings.TrimRight(to, "0123456789")
	if left == right {
		a, errA := strconv.ParseUint(from[len(left):], 10, 64)
		b, errB := strconv.ParseUint(to[len(right):], 10, 64)
		if errA == nil && errB == nil && b > a {
			diff += fmt.Sprintf(" (последнее число +%d)", b-a)
		}
	}
	return diff
}
