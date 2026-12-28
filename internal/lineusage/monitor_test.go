package lineusage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWindow(t *testing.T) {
	start := time.Now().Add(-80 * time.Second)
	m := &Monitor{}
	for i := range 17 {
		errCount := uint64(i)
		// 800/100 Mbit/s over 5-second intervals, wrap receive twice.
		rx, tx := uint64(i)*500000000, uint64(i)*62500000
		m.at = start.Add(time.Duration(i) * period)
		m.server.add(m.at, "eth0", "server", 1000, counters{rx: rx, tx: tx, rxErr: &errCount}, false)
		m.wan.add(m.at, "gateway", "wan", 0, counters{rx: uint64(uint32(rx)), tx: uint64(uint32(tx))}, true)
	}
	v := m.Snapshot()
	if v.ServerState != "ready" || v.WANState != "ready" || v.Server == nil || v.WAN == nil {
		t.Fatal(v)
	}
	for _, s := range []*Sample{v.Server, v.WAN} {
		if s.Seconds != 60 || s.RX != 800 || s.TX != 100 {
			t.Fatalf("bad delta %+v", s)
		}
	}
	if v.Server.LinkMbps != 1000 || *v.Server.RXErrors != 12 || v.Server.TXErrors != nil || v.WAN.RXErrors != nil {
		t.Fatal("optional counters")
	}
	m.Busy(true)
	if snap := m.Snapshot(); !snap.Busy || snap.Server != nil || snap.WAN != nil || snap.WANState != "busy" {
		t.Fatal(snap)
	}
	m.Busy(false)
	if snap := m.Snapshot(); snap.Busy || snap.Server != nil || snap.WAN != nil || snap.ServerState != "warming" {
		t.Fatal(snap)
	}
	if v.Server.RX != 800 {
		t.Fatal("historical sample mutated")
	}
}

func TestStateBoundaries(t *testing.T) {
	now := time.Now()
	series := series{}
	add := func(when time.Time, src string, n uint64) {
		series.add(when, "eth0", src, 1000, counters{rx: n}, false)
	}
	assert := func(when time.Time, state string) {
		t.Helper()
		got, actual := series.measure(when, false)
		if actual != state || (state == "ready") != (got != nil) {
			t.Fatalf("wanted %s, got %s (%v)", state, actual, got)
		}
	}
	assert(now, "unavailable")
	add(now, "eth0", 100)
	assert(now, "warming")
	add(now.Add(period), "eth0", 120)
	assert(now.Add(period), "ready")
	add(now.Add(2*period), "eth0", 0)
	assert(now.Add(2*period), "warming")
	add(now.Add(3*period), "eth1", 130)
	assert(now.Add(3*period), "warming")
	add(now.Add(4*period), "eth1", 140)
	assert(now.Add(4*period), "ready")
	assert(now.Add(7*period), "unavailable")
	add(now.Add(7*period), "eth1", 170)
	assert(now.Add(7*period), "warming")
	for _, test := range []struct {
		before, after uint64
		wan, ok       bool
	}{
		{1<<32 - 100, 10, false, false}, {1<<32 - 100, 10, true, true}, {6000, 0, true, false},
		{1<<32 + 1, 0, true, false}, {1<<32 - 1, 2 << 30, true, false}, {100, 200, true, true},
	} {
		if _, ok := increment(test.before, test.after, test.wan); ok != test.ok {
			t.Fatal(test)
		}
	}
}

func TestReadNIC(t *testing.T) {
	dir := t.TempDir() + string(os.PathSeparator)
	if err := os.Mkdir(filepath.Join(dir, "statistics"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("statistics/rx_bytes", "0")
	write("statistics/tx_bytes", "5000000000")
	write("statistics/tx_dropped", "4")
	write("statistics/rx_errors", "0")
	write("speed", "-1")
	got, speed, ok := readCounters(dir)
	if !ok || speed != 0 || got.tx != 5000000000 || got.rx != 0 || *got.txDrop != 4 || *got.rxErr != 0 || got.txErr != nil {
		t.Fatal("invalid NIC counters")
	}
	write("speed", "1000")
	if _, speed, ok := readCounters(dir); !ok || speed != 1000 {
		t.Fatal("link speed")
	}
	write("statistics/tx_bytes", "x")
	if _, _, ok := readCounters(dir); ok {
		t.Fatal("accepted invalid counter")
	}
	for _, invalid := range []string{"", "..", "default/eth0", "a\\b", " eth0", "eth0\n", strings.Repeat("x", 16)} {
		if validInterface(invalid) {
			t.Fatal(invalid)
		}
	}
}

func TestRouteSelection(t *testing.T) {
	raw := "Iface Destination Gateway Flags RefCnt Use Metric Mask\n" +
		"eth0 00000000 0100A8C0 0003 0 0 100 00000000\n" +
		"eth1 00000000 0101A8C0 0003 0 0 50 00000000\n" +
		"wlan0 00000000 0100A8C0 0002 0 0 3 00000000\n" +
		"bad 00000000 0100A8C0 0203 0 0 1 00000000\n" +
		"lo 00000000 00000000 0001 0 0 0 000000FF\n"
	r := defaultRoute(raw)
	if r.name != "eth1" || r.gateway.String() != "192.168.1.1" {
		t.Fatal(r)
	}
	r = defaultRoute(raw + "vpn1 00000000 00000000 0001 0 0 1 00000000\n")
	if r.name != "vpn1" || r.gateway.IsValid() {
		t.Fatal("non-default router should not be queried")
	}
}

func TestDisabledAndUnavailable(t *testing.T) {
	t.Setenv("ROUTER_SPEED_WAN", "off")
	t.Setenv("ROUTER_SPEED_INTERFACE", "../bogus")
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.Run(ctx)
	if m.Snapshot().WANState != "disabled" {
		t.Fatal("WAN not disabled")
	}
	m.at = time.Now()
	raw, err := json.Marshal(m.Snapshot())
	if err != nil || strings.Contains(string(raw), "\"server\":") || strings.Contains(string(raw), "\"wan\":") {
		t.Fatal(string(raw))
	}
}

func TestStalledWAN(t *testing.T) {
	var s series
	now := time.Now()
	for _, v := range []counters{{}, {rx: 1<<32 - 1, tx: 1500}, {rx: 30000, tx: 1<<32 - 1}} {
		s.add(now, "WAN", "control", 0, v, true)
		if sample, state := s.measure(now, true); sample != nil || state != "unavailable" {
			t.Fatal(sample, state)
		}
	}
	for i := range 13 {
		when := now.Add(time.Duration(i) * period)
		s.add(when, "WAN", "control", 0, counters{rx: 34, tx: 21}, true)
		want := "warming"
		if i == 12 {
			want = "unavailable"
		}
		if sample, state := s.measure(when, true); sample != nil || state != want {
			t.Fatal(i, sample, state)
		}
	}
	then := now.Add(13 * period)
	s.add(then, "WAN", "control", 0, counters{rx: 49, tx: 21}, true)
	if sample, state := s.measure(then, true); sample == nil || state != "ready" || sample.RX <= 0 {
		t.Fatal(sample, state)
	}
}

func TestWANPacketsAreNotMegabits(t *testing.T) {
	m := &Monitor{at: time.Now()}
	now := m.at
	m.wan.add(now.Add(-2*period), "WAN", "control", 0, counters{rx: 1, tx: 100}, true)
	m.wan.add(now.Add(-period), "WAN", "control", 0, counters{packets: true, rx: 1<<32 - 4, tx: 1}, true)
	if snap := m.Snapshot(); snap.WAN != nil || snap.WANPackets != nil || snap.WANState != "warming" {
		t.Fatal("mixed source baseline", snap)
	}
	m.wan.add(now, "WAN", "control", 0, counters{packets: true, rx: 6, tx: 101}, true)
	snap := m.Snapshot()
	if snap.WANState != "packets" || snap.WAN != nil || snap.WANPackets == nil || snap.WANPackets.RX != 2 || snap.WANPackets.TX != 20 || snap.WANPackets.Seconds != 5 {
		t.Fatal("invalid packet rates", snap)
	}
	raw, err := json.Marshal(snap)
	if err != nil || strings.Contains(string(raw), "\"wan\":") || !strings.Contains(string(raw), "\"wanPackets\":") {
		t.Fatal(string(raw))
	}
	m.Busy(true)
	if snap = m.Snapshot(); snap.WAN != nil || snap.WANPackets != nil || snap.WANState != "busy" {
		t.Fatal("contaminated measurement", snap)
	}
	m.Busy(false)
	for _, v := range []counters{{packets: true}, {packets: true, rx: 1<<32 - 1, tx: 1<<32 - 1}, {packets: true, rx: 91, tx: 73}} {
		m.wan = series{}
		m.wan.add(now.Add(-period), "WAN", "control", 0, v, true)
		m.wan.add(now, "WAN", "control", 0, v, true)
		if sample, state := m.wan.measure(now, true); sample != nil || state != "unavailable" {
			t.Fatal(sample, state)
		}
	}
}

func TestWANSourceMissingReceiveCounter(t *testing.T) {
	var s series
	now := time.Now()
	s.add(now.Add(-period), "WAN", "control", 0, counters{packets: true, tx: 1200}, true)
	s.add(now, "WAN", "control", 0, counters{packets: true, tx: 1250}, true)
	sample, state := s.measure(now, true)
	if state != "packets" || sample == nil || !sample.RXUnknown || sample.TXUnknown || sample.TX != 10 {
		t.Fatal(sample, state)
	}
}
