package lineusage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// A targeted unicast request to the current gateway, never a multicast
// enumeration. WANCommonInterfaceConfig is optional. No port mappings,
// subscriptions, configuration changes, DNS, HTTP redirects or proxy.
const wanService = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
const igdTimeout = 3500 * time.Millisecond

var errGateway = errors.New("gateway counters unavailable")

type gatewayReader struct {
	packetsUntil time.Time
	current      route
	control      string
	retryAt      time.Time
}

func (g *gatewayReader) read(ctx context.Context, r route, now time.Time) (counters, bool) {
	if r != g.current {
		*g = gatewayReader{current: r}
	}
	if !r.gateway.Is4() || !r.gateway.IsPrivate() || !r.local.Is4() || !r.local.IsPrivate() || now.Before(g.retryAt) {
		return counters{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, igdTimeout)
	defer cancel()
	c, err := g.measure(ctx, now)
	return g.observe(c, err, now)
}

func (g *gatewayReader) observe(c counters, err error, now time.Time) (counters, bool) {
	if err != nil {
		g.control = ""
		g.packetsUntil = time.Time{}
		g.retryAt = now.Add(retry)
		return counters{}, false
	}
	if !c.packets && unusableBytes(c) {
		// On some devices both byte counters saturate at MaxUint32.
		// Switch on the next poll, preserving the one-pair request budget.
		g.packetsUntil = now.Add(retry)
		return counters{}, false
	}
	return c, true
}

func unusableBytes(c counters) bool {
	const max32 = 1<<32 - 1
	return c.rx == max32 || c.tx == max32 || c.rx == 0 || c.tx == 0
}

func (g *gatewayReader) measure(ctx context.Context, now time.Time) (counters, error) {
	r := g.current
	httpClient := gatewayTransport(r)
	if g.control == "" {
		location, err := discover(ctx, r)
		if err != nil {
			return counters{}, err
		}
		descriptor, err := fetch(ctx, httpClient, location, "")
		if err != nil {
			return counters{}, err
		}
		endpoint, err := controlURL(descriptor, location, r.gateway)
		if err != nil {
			return counters{}, err
		}
		g.control = endpoint.String()
	}
	target, err := gatewayURL(g.control, nil, r.gateway)
	if err != nil {
		return counters{}, err
	}
	return totals(ctx, httpClient, target, now.Before(g.packetsUntil))
}

func totals(ctx context.Context, rt http.RoundTripper, target *url.URL, packets bool) (counters, error) {
	c := counters{packets: packets}
	prefix := "GetTotalBytes"
	if packets {
		prefix = "GetTotalPackets"
	}
	for _, action := range []string{prefix + "Received", prefix + "Sent"} {
		raw, err := fetch(ctx, rt, target, action)
		if err != nil {
			return counters{}, err
		}
		var reply struct {
			XMLName   xml.Name `xml:"Envelope"`
			RXPackets *uint64  `xml:"Body>GetTotalPacketsReceivedResponse>NewTotalPacketsReceived"`
			TXPackets *uint64  `xml:"Body>GetTotalPacketsSentResponse>NewTotalPacketsSent"`
			RX        *uint64  `xml:"Body>GetTotalBytesReceivedResponse>NewTotalBytesReceived"`
			TX        *uint64  `xml:"Body>GetTotalBytesSentResponse>NewTotalBytesSent"`
		}
		if xml.Unmarshal(raw, &reply) != nil {
			return counters{}, errGateway
		}
		switch {
		case action == "GetTotalPacketsReceived" && reply.RXPackets != nil:
			c.rx = *reply.RXPackets
		case action == "GetTotalPacketsSent" && reply.TXPackets != nil:
			c.tx = *reply.TXPackets
		case action == "GetTotalBytesReceived" && reply.RX != nil:
			c.rx = *reply.RX
		case action == "GetTotalBytesSent" && reply.TX != nil:
			c.tx = *reply.TX
		default:
			return counters{}, errGateway
		}
	}
	return c, nil
}

func discover(ctx context.Context, r route) (*url.URL, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: r.local.AsSlice()})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond)); err != nil {
		return nil, err
	}
	remote := netip.AddrPortFrom(r.gateway, 1900)
	request := "M-SEARCH * HTTP/1.1\r\nHOST: " + remote.String() + "\r\nMAN: \"ssdp:discover\"\r\nST: " + wanService + "\r\nUSER-AGENT: Linux/1 UPnP/1.1 Router/1\r\n\r\n"
	if _, err = conn.WriteToUDPAddrPort([]byte(request), remote); err != nil {
		return nil, err
	}
	var raw [8192]byte
	n, src, err := conn.ReadFromUDPAddrPort(raw[:])
	if err != nil || src.Addr().Unmap() != r.gateway || n == len(raw) {
		return nil, errGateway
	}
	return discoveryURL(raw[:n], r.gateway)
}

func discoveryURL(data []byte, gw netip.Addr) (*url.URL, error) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		return nil, errGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ST") != wanService {
		return nil, errGateway
	}
	return gatewayURL(resp.Header.Get("Location"), nil, gw)
}

// Validate the descriptor, optional URLBase, and control URLs separately.
// Only literal HTTP URLs for the exact gateway can enter the transport.
func gatewayURL(text string, base *url.URL, gw netip.Addr) (*url.URL, error) {
	text = strings.TrimSpace(text)
	if !gw.Is4() || !gw.IsPrivate() || len(text) == 0 || len(text) > 1024 || strings.ContainsAny(text, "?#\\") {
		return nil, errGateway
	}
	u, err := url.Parse(text)
	if err != nil || u.Opaque != "" || u.User != nil {
		return nil, errGateway
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	if u.Scheme != "http" || u.Hostname() != gw.String() || u.User != nil {
		return nil, errGateway
	}
	if u.Host != gw.String() {
		p, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || p == 0 || u.Host != gw.String()+":"+strconv.FormatUint(p, 10) {
			return nil, errGateway
		}
	}
	return u, nil
}

func controlURL(raw []byte, location *url.URL, gw netip.Addr) (*url.URL, error) {
	type service struct {
		Kind    string `xml:"serviceType"`
		Control string `xml:"controlURL"`
	}
	var doc struct {
		XMLName xml.Name  `xml:"root"`
		Base    string    `xml:"URLBase"`
		Top     []service `xml:"device>serviceList>service"`
		WAN     []service `xml:"device>deviceList>device>serviceList>service"`
	}
	if xml.Unmarshal(raw, &doc) != nil {
		return nil, errGateway
	}
	if strings.TrimSpace(doc.Base) != "" {
		var err error
		location, err = gatewayURL(doc.Base, nil, gw)
		if err != nil {
			return nil, errGateway
		}
	}
	for _, s := range append(doc.WAN, doc.Top...) {
		if strings.TrimSpace(s.Kind) == wanService {
			return gatewayURL(s.Control, location, gw)
		}
	}
	return nil, errGateway
}

func gatewayTransport(r route) *http.Transport {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: r.local.AsSlice()}, Timeout: time.Second}
	return &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dest, err := netip.ParseAddrPort(addr)
			if err != nil || dest.Addr() != r.gateway || !r.gateway.IsPrivate() || !r.gateway.Is4() || dest.Port() == 0 {
				return nil, errGateway
			}
			return d.DialContext(ctx, "tcp4", dest.String())
		},
	}
}

func fetch(ctx context.Context, rt http.RoundTripper, u *url.URL, action string) ([]byte, error) {
	method := http.MethodGet
	var body io.Reader
	if action != "" {
		if action != "GetTotalBytesReceived" && action != "GetTotalBytesSent" && action != "GetTotalPacketsReceived" && action != "GetTotalPacketsSent" {
			return nil, errGateway
		}
		method = http.MethodPost
		body = strings.NewReader(`<?xml version="1.0"?>` +
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
			`<s:Body><u:` + action + ` xmlns:u="` + wanService + `"></u:` + action + `></s:Body></s:Envelope>`)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if action != "" {
		req.Header.Set("SOAPAction", `"`+wanService+"#"+action+`"`)
		req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errGateway
	}
	const maxSize = 96 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, errGateway
	}
	return data, nil
}
