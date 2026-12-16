package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestLocalPackages(t *testing.T) {
	const list = "nginx\tinstalled\t1.24.0-2ubuntu7.1\n" +
		"openssh-server\tinstalled\t1:9.6p1-3ubuntu13.8\n" +
		"openssh-client\tinstalled\t1:9.6p1-3ubuntu13.8\n" +
		"apache2\tconfig-files\t2.4.10\n" +
		"dropbear\thalf-installed\t2022.10\n" +
		"postgresql-16:arm64\tinstalled\t16.2-1\n" +
		"nginx:--help\tinstalled\t1.2\n" +
		"redis-server\tinstalled\t--help\n" +
		"mysql-server-8.0\tinstalled\t8.0.40-1\n"
	const policy = `nginx:
  Installed: 1.24.0-2ubuntu7.1
  Candidate: 1.24.0-2ubuntu7.1
  Version table:
 *** 1.24.0-2ubuntu7.1 500
        500 https://private.example/mirror stable/main amd64 Packages
        100 /var/lib/dpkg/status
openssh-server:
  Installed: 1:9.6p1-3ubuntu13.8
  Candidate: 1:9.6p1-3ubuntu13.12
  Version table:
     1:9.6p1-3ubuntu13.12 500 (phased 20%)
        500 https://private.example/mirror updates/main amd64 Packages
 *** 1:9.6p1-3ubuntu13.8 100
        100 /var/lib/dpkg/status
postgresql-16:arm64:
  Installed: 16.2-1
  Candidate: 16.2-1
  Version table:
 *** 16.2-1 100
        100 /var/lib/dpkg/status
     16.1-1 500
        500 https://private.example/mirror stable/main arm64 Packages
mysql-server-8.0:
  Installed: 8.0.40-1
  Candidate: 8.0.39-1
  Version table:
 *** 8.0.40-1 100
        100 /var/lib/dpkg/status
     8.0.39-1 1001
       1001 https://private.example/mirror stable/main amd64 Packages
`
	var commands []string
	run := func(_ context.Context, binary string, args ...string) (string, error) {
		commands = append(commands, binary)
		switch binary {
		case "dpkg-query":
			if !slices.Equal(args, []string{"-W", `-f=${binary:Package}\t${db:Status-Status}\t${Version}\n`}) {
				t.Fatalf("unexpected query %v", args)
			}
			return list, nil
		case "apt-cache":
			if !slices.Equal(args, []string{"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "policy", "nginx", "openssh-server", "postgresql-16:arm64", "mysql-server-8.0"}) {
				t.Fatalf("unexpected policy %v", args)
			}
			return policy, nil
		case "dpkg":
			if slices.Equal(args, []string{"--compare-versions", "1:9.6p1-3ubuntu13.8", "lt", "1:9.6p1-3ubuntu13.12"}) {
				return "", nil
			}
			if slices.Equal(args, []string{"--compare-versions", "8.0.40-1", "lt", "8.0.39-1"}) {
				return "", errors.New("exit status 1")
			}
		}
		t.Fatalf("unexpected command %s %v", binary, args)
		return "", nil
	}
	got, err := localPackages(t.Context(), run)
	if err != nil || len(got) != 4 || !slices.Equal(commands, []string{"dpkg-query", "apt-cache", "dpkg", "dpkg"}) {
		t.Fatal(got, commands, err)
	}
	for i, want := range []struct{ product, status, candidate string }{
		{"nginx", "current", "1.24.0-2ubuntu7.1"},
		{"OpenSSH", "update", "1:9.6p1-3ubuntu13.12"},
		{"PostgreSQL", "unknown", ""},
		{"MySQL", "unknown", "8.0.39-1"},
	} {
		p := got[i]
		if p.Product != want.product || p.Status != want.status || p.Candidate != want.candidate || p.Installed == "" || p.Difference == "" {
			t.Errorf("%d: %+v", i, p)
		}
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "private.example") || !strings.Contains(string(raw), `"status":"update"`) {
		t.Fatal(string(raw), err)
	}
}

func TestLocalPackagesIncompleteEvidence(t *testing.T) {
	const list = "nginx\tinstalled\t1.20-1\n"
	const header = "nginx:\n  Installed: 1.20-1\n  Candidate: 1.20-1\n  Version table:\n"
	const indexed = " *** 1.20-1 500\n        500 file:/mirror stable/main amd64 Packages\n"
	for _, tc := range []struct {
		name, policy string
		err          error
	}{
		{"no APT", "", errors.New("binary missing")},
		{"partial APT failure", header + indexed, errors.New("partial")},
		{"empty", "", nil},
		{"no source", header + " *** 1.20-1 100\n        100 /var/lib/dpkg/status\n", nil},
		{"concurrent change", strings.Replace(header, "Installed: 1.20-1", "Installed: 1.21-2", 1) + indexed, nil},
		{"no candidate", strings.Replace(header, "Candidate: 1.20-1", "Candidate: (none)", 1) + indexed, nil},
		{"different package", strings.Replace(header, "nginx:", "nginx:arm64:", 1) + indexed, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := localPackages(t.Context(), func(_ context.Context, binary string, args ...string) (string, error) {
				switch binary {
				case "dpkg-query":
					return list, nil
				case "apt-cache":
					return tc.policy, tc.err
				}
				t.Fatalf("unexpected comparison %s %v", binary, args)
				return "", nil
			})
			if err != nil || len(got) != 1 || got[0].Status != "unknown" || got[0].Installed != "1.20-1" || got[0].Candidate != "" {
				t.Fatal(got, err)
			}
		})
	}
}

func TestLocalPackagesFailureAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	run := func(_ context.Context, cmd string, _ ...string) (string, error) {
		if cmd != "dpkg-query" {
			t.Fatalf("unexpected command %s", cmd)
		}
		return "nginx\tinstalled\t1.10-1\n", errors.New("internal details")
	}
	if got, err := localPackages(ctx, run); err == nil || got != nil || strings.Contains(err.Error(), "internal details") {
		t.Fatal(got, err)
	}
	cancel()
	if _, err := localPackages(ctx, run); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var out packageOutput
	if _, err := io.Copy(&out, strings.NewReader(strings.Repeat("x", 4<<20+1))); err == nil || out.body.Len() > 4<<20 {
		t.Fatal("package output was not bounded")
	}
}

func TestPackageDifference(t *testing.T) {
	for _, tc := range []struct{ from, to, label, delta string }{
		{"1:9.6p1-3ubuntu13.8", "1:9.6p1-3ubuntu13.12", "Редакция пакета", "+4"},
		{"1.0-1", "1.0-6", "Редакция пакета", "+5"},
		{"1.12.6", "1.12.12", "Версия программы", "+6"},
		{"1.2-9", "1.3-1", "Версия программы", ""},
		{"1.2~rc1-1", "1.2-1", "Версия программы", ""},
		{"1:2.5-2", "2:1.0-1", "Версия пакета с изменением эпохи", ""},
	} {
		diff := packageDifference(tc.from, tc.to)
		if !strings.HasPrefix(diff, tc.label+" "+tc.from+" → "+tc.to) ||
			!strings.Contains(diff, tc.delta) || (tc.delta == "" && strings.Contains(diff, "последнее число")) {
			t.Error(diff)
		}
	}
}
