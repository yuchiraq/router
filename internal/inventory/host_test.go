package inventory

import (
	"context"
	"encoding/json"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestReleaseNameSafe(t *testing.T) {
	for raw, want := range map[string]string{
		"PRETTY_NAME=\"Ubuntu 24.04 LTS\"": "Ubuntu 24.04 LTS", "NAME='Test Linux'\nVERSION_ID=13": "Test Linux 13",
		"PRETTY_NAME=\"bad\\nvalue\"\nNAME=Fallback": "Fallback", "ID=debian": "",
	} {
		if got := osName(raw); got != want {
			t.Errorf("%q => %q, want %q", raw, got, want)
		}
	}
}

func TestLocalHostUnavailablePackages(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	now := time.Now()
	h := LocalHost(ctx, now)
	if h.Version != 1 || !h.At.Equal(now) || h.At.Location() != time.UTC || h.OS == "" || !h.PackagesUnavailable {
		t.Fatalf("Expected basic host details without a package list")
	}
	if h.Addresses == nil || h.Packages == nil || len(h.Listeners) != 0 {
		t.Fatal("Local reviews should never associate installed packages with sockets")
	}
	raw, err := json.Marshal(h)
	if err != nil || !strings.Contains(string(raw), `"listeners":[]`) {
		t.Fatal("JSON shape incompatible with the v1 UI", err)
	}
}

func TestRouterBuildRevision(t *testing.T) {
	for _, tc := range []struct {
		revision string
		modified bool
		want     string
	}{
		{strings.Repeat("1234567890", 4), false, "123456789012"},
		{strings.Repeat("abcd", 16), true, "abcdabcdabcd + изменения"},
		{"", false, ""}, {"too-short", true, ""}, {strings.Repeat("zz", 20), false, ""},
	} {
		info := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: tc.revision}}}
		if tc.modified {
			info.Settings = append(info.Settings, debug.BuildSetting{Key: "vcs.modified", Value: "true"})
		}
		p, ok := routerPackage(info)
		if ok != (tc.want != "") || p.Installed != tc.want || (ok && (p.Status != "unknown" || p.Candidate != "" || p.Name != "router")) {
			t.Errorf("Unexpected build info for %q: %#v", tc.revision, p)
		}
	}
}
