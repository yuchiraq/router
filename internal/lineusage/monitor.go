// Package lineusage measures background traffic without generating test payloads.
// Server interface counters include LAN traffic. WAN counters, if supplied by
// the gateway, cover its entire uplink. Their difference is not a client meter.
package lineusage

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	period = 5 * time.Second
	window = time.Minute
	retry  = 15 * time.Minute
)

// Sample rates are decimal Mbit/s over Seconds, except for WANPackets which
// uses packets/s in both directions. Nil error counters are unknown,
// not a measured zero. LinkMbps is the negotiated server link rate, if known.
type Sample struct {
	RXUnknown bool    `json:"rxUnknown,omitempty"`
	TXUnknown bool    `json:"txUnknown,omitempty"`
	Name      string  `json:"name"`
	RX        float64 `json:"rx"`
	TX        float64 `json:"tx"`
	Seconds   int     `json:"seconds"`
	LinkMbps  int     `json:"linkMbps,omitempty"`
	RXErrors  *uint64 `json:"rxErrors,omitempty"`
	TXErrors  *uint64 `json:"txErrors,omitempty"`
	RXDropped *uint64 `json:"rxDropped,omitempty"`
	TXDropped *uint64 `json:"txDropped,omitempty"`
}

type Snapshot struct {
	WANPackets  *Sample   `json:"wanPackets,omitempty"`
	At          time.Time `json:"at"`
	Busy        bool      `json:"busy"`
	Server      *Sample   `json:"server,omitempty"`
	WAN         *Sample   `json:"wan,omitempty"`
	ServerState string    `json:"serverState"`
	WANState    string    `json:"wanState"`
}

type counters struct {
	packets                      bool
	rx, tx                       uint64
	rxErr, txErr, rxDrop, txDrop *uint64
}

type point struct {
	at time.Time
	counters
}

type series struct {
	unchangedSince time.Time
	name, source   string
	speed          int
	points         []point
}

// IGD counters are historically unsigned 32-bit values. Only accept a wrap
// close to the boundary. A reboot or a reset must not generate a huge spike.
func increment(start, end uint64, wan bool) (uint64, bool) {
	if end >= start {
		return end - start, true
	}
	if wan && start >= 3<<30 && start < 1<<32 && end < 1<<30 {
		return (1 << 32) - start + end, true
	}
	return 0, false
}

func (s *series) add(now time.Time, name, source string, speed int, c counters, wan bool) {
	n := len(s.points)
	if wan && !c.packets && unusableBytes(c) {
		*s = series{}
		return
	}
	if n > 0 {
		prev := s.points[n-1]
		_, okRX := increment(prev.rx, c.rx, wan)
		_, okTX := increment(prev.tx, c.tx, wan)
		if prev.packets != c.packets || source != s.source || speed != s.speed || !okRX || !okTX || !now.After(prev.at) || now.Sub(prev.at) > 2*period {
			s.points = nil
		}
	}
	if len(s.points) == 0 || s.points[n-1].rx != c.rx || s.points[n-1].tx != c.tx {
		s.unchangedSince = now
	}
	s.name, s.source, s.speed = name, source, speed
	s.points = append(s.points, point{now, c})
	// Allow subsecond timer jitter while keeping the rounded duration <= 60s.
	for len(s.points) > 1 && now.Sub(s.points[0].at).Round(time.Second) > window {
		s.points = s.points[1:]
	}
}

func optionalDelta(first, last *uint64) *uint64 {
	if first == nil || last == nil || *last < *first {
		return nil
	}
	delta := *last - *first
	return &delta
}

func (s *series) measure(now time.Time, wan bool) (*Sample, string) {
	n := len(s.points)
	if n == 0 || now.Sub(s.points[n-1].at) > 2*period {
		return nil, "unavailable"
	}
	first, last := s.points[0], s.points[n-1]
	duration := last.at.Sub(first.at)
	if duration < time.Second {
		return nil, "warming"
	}
	var rx, tx uint64
	// Accumulate adjacent deltas. A busy gigabit uplink can wrap more than
	// once per minute even though no wrap is missed at the polling interval.
	for i := 1; i < n; i++ {
		d, _ := increment(s.points[i-1].rx, s.points[i].rx, wan)
		u, _ := increment(s.points[i-1].tx, s.points[i].tx, wan)
		rx += d
		tx += u
	}
	if wan && rx == 0 && tx == 0 {
		// Some firmwares publish a plausible but frozen pair. Only show
		// activity once at least one real counter change was observed.
		if now.Sub(s.unchangedSince) >= window || last.packets {
			return nil, "unavailable"
		}
		return nil, "warming"
	}
	scale, state := 8.0/1e6, "ready"
	if last.packets {
		scale, state = 1, "packets"
	}
	rate := func(units uint64) float64 { return float64(units) * scale / duration.Seconds() }
	// A gateway may implement just one direction. A counter stuck at
	// zero or at the 32-bit ceiling cannot establish a zero rate.
	missing := func(delta, total uint64) bool {
		return wan && delta == 0 && (total == 0 || total == 1<<32-1)
	}
	return &Sample{Name: s.name, RX: rate(rx), TX: rate(tx), Seconds: int(duration.Round(time.Second) / time.Second), LinkMbps: s.speed,
		RXUnknown: missing(rx, last.rx), TXUnknown: missing(tx, last.tx),
		RXErrors: optionalDelta(first.rxErr, last.rxErr), TXErrors: optionalDelta(first.txErr, last.txErr),
		RXDropped: optionalDelta(first.rxDrop, last.rxDrop), TXDropped: optionalDelta(first.txDrop, last.txDrop)}, state
}

type Monitor struct {
	iface       string
	disableWAN  bool
	mu          sync.Mutex
	busy        bool
	generation  uint64
	server, wan series
	at          time.Time
}

func New() *Monitor {
	return &Monitor{iface: strings.TrimSpace(os.Getenv("ROUTER_SPEED_INTERFACE")),
		disableWAN: strings.EqualFold(strings.TrimSpace(os.Getenv("ROUTER_SPEED_WAN")), "off")}
}

// Busy brackets a speed test. Never average across either boundary, even if a
// complete short test ran while an earlier gateway request was in flight.
func (m *Monitor) Busy(active bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if active == m.busy {
		return
	}
	m.generation++
	m.busy = active
	m.server, m.wan = series{}, series{}
	m.at = time.Time{}
}

// Snapshot only reads memory and never contacts the router.
func (m *Monitor) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	v := Snapshot{At: m.at.UTC(), Busy: m.busy}
	if v.At.IsZero() {
		v.At = now.UTC()
	}
	v.Server, v.ServerState = m.server.measure(now, false)
	v.WAN, v.WANState = m.wan.measure(now, true)
	if v.WANState == "packets" {
		v.WANPackets, v.WAN = v.WAN, nil
	}
	if m.at.IsZero() {
		v.ServerState, v.WANState = "warming", "warming"
	}
	if m.busy {
		v.ServerState, v.WANState = "busy", "busy"
	}
	if m.disableWAN {
		v.WANState = "disabled"
	}
	return v
}

// Run starts one sampling loop and stops on ctx cancellation.
func (m *Monitor) Run(ctx context.Context) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	var gateway gatewayReader
	for ctx.Err() == nil {
		m.mu.Lock()
		busy, gen := m.busy, m.generation
		m.mu.Unlock()
		if !busy {
			route := systemRoute(m.iface)
			c, speed, ok := readNIC(route.name)
			at := time.Now()
			m.mu.Lock()
			if m.generation == gen {
				m.at = at
				if ok {
					m.server.add(at, route.name, route.key(), speed, c, false)
				} else {
					m.server = series{}
				}
			}
			m.mu.Unlock()
			if !m.disableWAN {
				wc, known := gateway.read(ctx, route, at)
				m.mu.Lock()
				if m.generation == gen {
					if known {
						m.wan.add(time.Now(), "WAN · UPnP", route.key()+gateway.control, 0, wc, true)
					} else {
						m.wan = series{}
					}
				}
				m.mu.Unlock()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
