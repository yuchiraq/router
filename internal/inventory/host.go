package inventory

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"time"
)

// HostInventory contains only package metadata and confirmed local TCP bindings.
// No client IPs, process arguments or credentials belong in the snapshot.
type HostInventory struct {
	OS        string     `json:"os"`
	Kernel    string     `json:"kernel"`
	Addresses []string   `json:"addresses"`
	Version   int        `json:"version"`
	At        time.Time  `json:"at"`
	Packages  []Package  `json:"packages"`
	Listeners []Listener `json:"listeners"`
}
type Listener struct {
	Replaced bool   `json:"replaced,omitempty"`
	IP       string `json:"ip"`
	Port     uint16 `json:"port"`
	Package  string `json:"package"`
}

var errSnapshot = errors.New("invalid or expired host inventory")

func ReadHost(path string, now time.Time) (*HostInventory, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 || st.Mode()&0022 != 0 {
		return nil, errSnapshot
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var host HostInventory
	if json.Unmarshal(raw, &host) != nil || host.Version != 1 || host.At.After(now.Add(time.Minute)) || now.Sub(host.At) > 30*time.Minute ||
		len(host.OS) > 256 || len(host.Kernel) > 128 || len(host.Addresses) > 512 || len(host.Packages) > 256 || len(host.Listeners) > 4096 {
		return nil, errSnapshot
	}
	for _, raw := range host.Addresses {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.IsMulticast() || ip.IsUnspecified() {
			return nil, errSnapshot
		}
	}
	names := map[string]bool{}
	for _, p := range host.Packages {
		if p.Name == "" || p.Installed == "" || p.Product == "" || names[p.Name] ||
			(p.Status != "unknown" && p.Status != "current" && p.Status != "update") ||
			(p.Status == "current" && p.Candidate != p.Installed) ||
			(p.Status == "update" && (p.Candidate == "" || p.Candidate == p.Installed)) {
			return nil, errSnapshot
		}
		names[p.Name] = true
	}
	for _, l := range host.Listeners {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil || ip.Zone() != "" || ip.IsMulticast() || ip.IsUnspecified() || l.Port == 0 || !names[l.Package] {
			return nil, errSnapshot
		}
	}
	if host.Listeners == nil {
		host.Listeners = []Listener{}
	}
	if host.Packages == nil {
		host.Packages = []Package{}
	}
	return &host, nil
}
