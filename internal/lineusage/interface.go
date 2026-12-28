package lineusage

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type route struct {
	name           string
	gateway, local netip.Addr
}

func (r route) key() string { return r.name + "|" + r.gateway.String() + "|" + r.local.String() }

func validInterface(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("_.-@", ch)) {
			return false
		}
	}
	return true
}

func defaultRoute(data string) route {
	var best route
	var bestMetric uint64
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || !validInterface(f[0]) || f[1] != "00000000" || f[7] != "00000000" || len(f[2]) != 8 {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&1 == 0 || flags&0x200 != 0 {
			continue
		}
		metric, err := strconv.ParseUint(f[6], 10, 32)
		if err != nil || best.name != "" && metric >= bestMetric {
			continue
		}
		ipv4, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil {
			continue
		}
		var ip [4]byte
		binary.NativeEndian.PutUint32(ip[:], uint32(ipv4))
		best = route{name: f[0]}
		if flags&2 != 0 {
			best.gateway = netip.AddrFrom4(ip)
		}
		bestMetric = metric
	}
	return best
}

// Limit discovery to the directly attached private gateway of the default
// route. A manually selected non-default interface only yields NIC counters.
func systemRoute(override string) route {
	data, _ := os.ReadFile("/proc/net/route")
	r := defaultRoute(string(data))
	if override != "" && override != r.name {
		return route{name: override}
	}
	if !r.gateway.IsPrivate() {
		return r
	}
	nic, err := net.InterfaceByName(r.name)
	if err != nil || nic.Flags&net.FlagUp == 0 {
		return r
	}
	addrs, err := nic.Addrs()
	if err != nil {
		return r
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsPrivate() && prefix.Addr() != r.gateway && prefix.Contains(r.gateway) {
			r.local = prefix.Addr()
			break
		}
	}
	return r
}

func readNIC(name string) (counters, int, bool) {
	if !validInterface(name) {
		return counters{}, 0, false
	}
	return readCounters("/sys/class/net/" + name + "/")
}

func readCounters(dir string) (counters, int, bool) {
	read := func(file string) *uint64 {
		text, err := os.ReadFile(dir + file)
		if err != nil {
			return nil
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(text)), 10, 64)
		if err != nil {
			return nil
		}
		return &n
	}
	rx, tx := read("statistics/rx_bytes"), read("statistics/tx_bytes")
	if rx == nil || tx == nil {
		return counters{}, 0, false
	}
	speed := 0
	if s := read("speed"); s != nil && *s > 0 && *s <= 2000000 {
		speed = int(*s)
	}
	return counters{rx: *rx, tx: *tx, rxErr: read("statistics/rx_errors"), txErr: read("statistics/tx_errors"),
		rxDrop: read("statistics/rx_dropped"), txDrop: read("statistics/tx_dropped")}, speed, true
}
