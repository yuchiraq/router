package inventory

import (
	"context"
	"encoding/hex"
	"runtime/debug"
	"time"
)

// HostInventory describes the machine running Router. A package being
// installed does not establish a binding to a TCP port.
type HostInventory struct {
	OS                  string     `json:"os"`
	Kernel              string     `json:"kernel"`
	Addresses           []string   `json:"addresses"`
	Version             int        `json:"version"`
	At                  time.Time  `json:"at"`
	Packages            []Package  `json:"packages"`
	PackagesUnavailable bool       `json:"packagesUnavailable,omitempty"`
	Listeners           []Listener `json:"listeners"`
}

// Kept for compatibility with the v1 JSON format. Embedded reviews always
// emit an empty array and never inspect other processes or their sockets.
type Listener struct {
	Replaced bool   `json:"replaced,omitempty"`
	IP       string `json:"ip"`
	Port     uint16 `json:"port"`
	Package  string `json:"package"`
}

func LocalHost(ctx context.Context, now time.Time) *HostInventory {
	h := &HostInventory{Version: 1, At: now.UTC(), Listeners: []Listener{}}
	fillHostOS(h)
	packages, err := LocalPackages(ctx)
	if err != nil {
		h.PackagesUnavailable = true
		packages = []Package{}
	}
	if info, ok := debug.ReadBuildInfo(); ok && len(packages) < 256 {
		if p, ok := routerPackage(info); ok {
			packages = append(packages, p)
		}
	}
	h.Packages = packages
	return h
}

func routerPackage(info *debug.BuildInfo) (Package, bool) {
	var revision string
	var modified bool
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if len(revision) != 40 && len(revision) != 64 {
		return Package{}, false
	}
	if _, err := hex.DecodeString(revision); err != nil {
		return Package{}, false
	}
	version := revision[:12]
	if modified {
		version += " + изменения"
	}
	return Package{
		Name: "router", Product: "Router", Installed: version, Status: "unknown",
		Difference: "Версия запущенной сборки Router в Git. Сравнение с APT неприменимо.",
	}, true
}
