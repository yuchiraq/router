package inventory

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Read only display names. Never source os-release or expand shell expressions.
func osName(text string) string {
	var name, version string
	for line := range strings.SplitSeq(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || (key != "PRETTY_NAME" && key != "NAME" && key != "VERSION_ID") {
			continue
		}
		if strings.HasPrefix(value, "\"") {
			v, err := strconv.Unquote(value)
			if err != nil {
				continue
			}
			value = v
		} else if strings.HasPrefix(value, "'") {
			if len(value) < 2 || !strings.HasSuffix(value, "'") {
				continue
			}
			value = value[1 : len(value)-1]
		}
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 180 || strings.IndexFunc(value, unicode.IsControl) != -1 {
			continue
		}
		switch key {
		case "PRETTY_NAME":
			return value
		case "NAME":
			name = value
		case "VERSION_ID":
			if len(value) <= 50 {
				version = value
			}
		}
	}
	if name != "" {
		return strings.TrimSpace(name + " " + version)
	}
	return ""
}

func fillHostOS(h *HostInventory) {
	switch runtime.GOOS {
	case "linux":
		fillLinuxVersion(h)
	case "windows":
		h.OS = "Windows"
	case "darwin":
		h.OS = "macOS"
	default:
		h.OS = runtime.GOOS
	}
	h.Addresses = []string{}
	addresses, _ := net.InterfaceAddrs()
	for _, addr := range addresses {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil {
			continue
		}
		ip := p.Addr().Unmap()
		if (ip.IsGlobalUnicast() || ip.IsLoopback()) && !ip.IsLinkLocalUnicast() && len(h.Addresses) < 512 {
			h.Addresses = append(h.Addresses, ip.String())
		}
	}
	slices.Sort(h.Addresses)
	h.Addresses = slices.Compact(h.Addresses)
}

func fillLinuxVersion(h *HostInventory) {
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if raw, err := os.ReadFile(path); err == nil {
			h.OS = osName(string(raw))
			if h.OS != "" {
				break
			}
		}
	}
	if h.OS == "" {
		h.OS = "Linux"
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		s := strings.TrimSpace(string(raw))
		if len(s) <= 128 && strings.IndexFunc(s, unicode.IsControl) == -1 {
			h.Kernel = s
		}
	}
}
