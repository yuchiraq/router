package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestReleaseNameSafe(t *testing.T) {
	for raw, want := range map[string]string{
		"PRETTY_NAME=\"Ubuntu 24.04 LTS\"": "Ubuntu 24.04 LTS", "NAME='Test Linux'\nVERSION_ID=13": "Test Linux 13",
		"PRETTY_NAME=\"bad\\nvalue\"\nNAME=Fallback": "Fallback", "ID=debian": "",
	} {
		if got := osName(raw); got != want {
			t.Errorf("%q => %q", raw, got)
		}
	}
}
func TestInventorySnapshotExpiry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux file mode checks")
	}
	now := time.Now()
	path := filepath.Join(t.TempDir(), "services.json")
	h := HostInventory{Version: 1, At: now, OS: "Example OS", Packages: []Package{{Name: "pkg", Product: "Product", Installed: "1", Candidate: "2", Status: "update"}}, Listeners: []Listener{{IP: "192.0.2.1", Port: 2222, Package: "pkg"}}}
	check := func(expected bool) {
		raw, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = ReadHost(path, now); (err == nil) != expected {
			t.Fatalf("expected valid=%t got %v", expected, err)
		}
	}
	check(true)
	h.At = now.Add(-31 * time.Minute)
	check(false)
	h.At = now.Add(2 * time.Minute)
	check(false)
	h.At = now
	h.Listeners[0].IP = "::"
	check(false)
	h.Listeners[0].IP = "2001:db8::1"
	check(true)
	h.Listeners[0].Package = "not-installed"
	check(false)
	h.Listeners = nil
	h.Packages[0].Status = "current"
	check(false)
}
