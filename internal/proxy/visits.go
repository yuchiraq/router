package proxy

import (
	"bufio"
	"net"
	"net/http"
	"time"

	"router/internal/history"
	"router/internal/notify"
)

// SetVisitSink installs a non-blocking observer before the proxy starts.
func (p *Proxy) SetVisitSink(sink func(history.Visit)) { p.visitSink = sink }

// Record the committed status as soon as possible. A stream or a WebSocket
// may remain open long after the HTTP response has been sent.
type visitWriter struct {
	http.ResponseWriter
	visit *history.Visit
	sink  func(history.Visit)
}

func (w *visitWriter) send(status int) {
	if w.sink == nil {
		return
	}
	w.visit.Status = status
	w.sink(*w.visit)
	w.sink = nil
}

func (w *visitWriter) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.send(status)
	}
}

func (w *visitWriter) Write(p []byte) (int, error) {
	// Preserve the server's implicit status and content-type detection.
	w.send(http.StatusOK)
	return w.ResponseWriter.Write(p)
}

// Let ReverseProxy use ResponseController for flushing, deadlines and upgrades.
func (w *visitWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// For protocol upgrades ReverseProxy writes the 101 directly on the socket
// after hijacking it. A failed hijack goes through its usual error handler.
func (w *visitWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.send(http.StatusSwitchingProtocols)
	}
	return conn, rw, err
}

func (p *Proxy) markSuspicious(visit *history.Visit, reason string) bool {
	if p.reputation == nil {
		return false
	}
	d := p.reputation.MarkSuspiciousWithDecision(visit.IP, reason)
	if d.Triggered {
		visit.BanAt = d.At
		visit.WindowHits = d.WindowHits
		visit.WindowSec = d.WindowSec
		if p.notifier != nil {
			p.notifier.Notify("auto_ban", "auto-ban:"+visit.IP, "🤖 Auto-ban activated\nip: "+visit.IP+"\nreason: too many suspicious requests\nuntil: "+d.Until.Format(time.RFC3339))
		}
	}
	return d.Triggered
}

func alert(visit history.Visit, reason string) string {
	return notify.BuildProxyAlert(visit.Method, visit.Path, visit.Domain, visit.IP, reason)
}
