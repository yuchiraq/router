package inventory

import (
	"cmp"
	"context"
	"debug/buildinfo"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	psnet "github.com/shirou/gopsutil/net"
)

const routerBinary = "/opt/router/current/router"

// Only accept executable files from the installed package lists.
type executable struct {
	name string
	stat os.FileInfo
}

func installedExecutables(ctx context.Context, packages []Package) map[string]executable {
	result := make(map[string]executable)
	for _, p := range packages {
		files, err := runPackageQuery(ctx, "dpkg-query", "-L", p.Name)
		if err != nil {
			continue
		}
		for path := range strings.SplitSeq(files, "\n") {
			if !strings.HasPrefix(path, "/usr/") && !strings.HasPrefix(path, "/sbin/") {
				continue
			}
			st, err := os.Lstat(path)
			if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 {
				continue
			}
			real, err := filepath.EvalSymlinks(path)
			if err == nil {
				result[real] = executable{p.Name, st}
			}
		}
	}
	if path, err := filepath.EvalSymlinks(routerBinary); err == nil {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
			result[path] = executable{"router", st}
		}
	}
	return result
}
func routerPackage() (Package, bool) {
	p := Package{Name: "router", Product: "Router", Status: "unknown", Difference: "Версия сборки в Git. Сравнение с APT неприменимо."}
	info, err := buildinfo.ReadFile(routerBinary)
	if err == nil {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				if _, err := hex.DecodeString(s.Value); err == nil {
					p.Installed = s.Value[:12]
					return p, true
				}
			}
		}
	}
	return p, false
}
func processPackage(pid int32, executables map[string]executable) (string, bool) {
	path := fmt.Sprintf("/proc/%d/exe", pid)
	target, err := os.Readlink(path)
	if err != nil {
		return "", false
	}
	name, deleted := strings.CutSuffix(target, " (deleted)")
	e, ok := executables[name]
	if !ok {
		return "", false
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", false
	}
	if os.SameFile(st, e.stat) {
		return e.name, false
	}
	// An upgrade can unlink the running executable. Report the installed
	// package separately, never claiming its version is the running one.
	if deleted && e.name != "router" {
		root, err := os.Stat(fmt.Sprintf("/proc/%d/root%s", pid, name))
		if err == nil && os.SameFile(root, e.stat) {
			return e.name, true
		}
	}
	return "", false
}

func localBindings(raw string, hostIPs []string) []string {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return nil
	}
	addr = addr.Unmap()
	if !addr.IsUnspecified() {
		if addr.IsLoopback() || slices.Contains(hostIPs, addr.String()) {
			return []string{addr.String()}
		}
		return nil
	}
	var result []string
	for _, str := range hostIPs {
		if ip, err := netip.ParseAddr(str); err == nil && ip.Is4() == addr.Is4() {
			result = append(result, str)
		}
	}
	return result
}

func CollectHost(ctx context.Context) (HostInventory, error) {
	h := HostInventory{Version: 1, At: time.Now().UTC(), Listeners: []Listener{}}
	fillHostOS(&h)
	packages, err := LocalPackages(ctx)
	if err != nil {
		return h, err
	}
	if len(packages) > 255 {
		return h, errSnapshot
	}
	h.Packages = packages
	files := installedExecutables(ctx, packages)
	// A socket activated by systemd may be shared with PID 1. Looking up
	// sockets by verified package process avoids assigning it to the manager.
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return h, err
	}
	ns, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return h, err
	}
	seen := make(map[Listener]bool)
	router, hasVersion := routerPackage()
	hasRouter := false
	for _, dir := range dirs {
		if ctx.Err() != nil {
			return h, ctx.Err()
		}
		if !dir.IsDir() {
			continue
		}
		id, err := strconv.ParseInt(dir.Name(), 10, 32)
		if err != nil || id <= 1 {
			continue
		}
		pid := int32(id)
		name, replaced := processPackage(pid, files)
		if name == "" || name == "router" && !hasVersion {
			continue
		}
		other, err := os.Stat("/proc/" + dir.Name() + "/ns/net")
		if err != nil || !os.SameFile(ns, other) {
			continue
		}
		sockets, err := psnet.ConnectionsPidWithoutUidsWithContext(ctx, "tcp", pid)
		if err != nil || len(sockets) == 0 {
			continue
		}
		if again, old := processPackage(pid, files); again != name || old != replaced {
			continue
		}
		for _, socket := range sockets {
			if socket.Status != "LISTEN" || socket.Pid != pid || socket.Laddr.Port == 0 || socket.Laddr.Port > 65535 {
				continue
			}
			for _, ip := range localBindings(socket.Laddr.IP, h.Addresses) {
				l := Listener{IP: ip, Port: uint16(socket.Laddr.Port), Package: name, Replaced: replaced}
				if seen[l] {
					continue
				}
				seen[l] = true
				if name == "router" {
					hasRouter = true
				}
				h.Listeners = append(h.Listeners, l)
				if len(h.Listeners) > 4096 {
					return h, errSnapshot
				}
			}
		}
	}
	if hasRouter {
		h.Packages = append(h.Packages, router)
	}
	slices.SortFunc(h.Listeners, func(a, b Listener) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.IP, b.IP), cmp.Compare(a.Package, b.Package))
	})
	return h, ctx.Err()
}
