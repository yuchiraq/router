package lineusage

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPinnedURL(t *testing.T) {
	ip := netip.MustParseAddr("192.168.0.1")
	base, err := gatewayURL("http://192.168.0.1:5000/root/schema.xml", nil, ip)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "http://example.test/", "//192.168.0.2/svc", "//192.168.0.1.example.test/", "http://127.0.0.1/",
		"http://u@192.168.0.1/", "http://[::ffff:192.168.0.1]/", "http://169.254.169.254/",
		"http://192.168.0.1:555555/", "http://192.168.0.1:0/", "http://192.168.0.1:/", "//[::1]/", "ftp://192.168.0.1/",
		"http://192.168.0.1/settings?foo=1", "/service#fragment", "http://192.168.0.1/x\r\nY:1"} {
		if u, err := gatewayURL(bad, base, ip); err == nil {
			t.Errorf("accepted %q as %q", bad, u)
		}
	}
	for _, raw := range []string{"http://192.168.0.1:5200/service", "/upnp/wan", "../control", "//192.168.0.1/desc"} {
		if _, err := gatewayURL(raw, base, ip); err != nil {
			t.Errorf("rejected %q", raw)
		}
	}
	if _, err := gatewayURL("http://127.0.0.1", nil, netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("accepted loopback")
	}
}

func TestDescription(t *testing.T) {
	ip := netip.MustParseAddr("192.168.0.1")
	reply := "HTTP/1.1 200 OK\r\nST: " + wanService + "\r\nLOCATION: http://192.168.0.1:5000/desc.xml\r\n\r\n"
	desc, err := discoveryURL([]byte(reply), ip)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{strings.Replace(reply, "200", "302", 1), strings.Replace(reply, wanService, "other", 1), strings.Replace(reply, ip.String(), "example.test", 1)} {
		if _, err := discoveryURL([]byte(r), ip); err == nil {
			t.Fatal("accepted invalid SSDP response")
		}
	}
	data := `<root xmlns="urn:schemas-upnp-org:device-1-0"><URLBase>http://192.168.0.1:5100/upnp/</URLBase><device><deviceList><device>
 <serviceList><service><serviceType>` + wanService + `</serviceType><controlURL>control</controlURL></service></serviceList>
 </device></deviceList></device></root>`
	u, err := controlURL([]byte(data), desc, ip)
	if err != nil || u.String() != "http://192.168.0.1:5100/upnp/control" {
		t.Fatal(u, err)
	}
	for _, bad := range []string{strings.Replace(data, ip.String(), "example.test", 1), strings.Replace(data, ">control<", ">http://192.168.0.2/<", 1), strings.Replace(data, wanService, "other", 1)} {
		if _, err := controlURL([]byte(bad), desc, ip); err == nil {
			t.Fatal("accepted bad descriptor")
		}
	}
}

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestReadOnlySOAP(t *testing.T) {
	target, _ := url.Parse("http://192.168.0.1/control")
	var count int
	rt := fakeTransport(func(req *http.Request) (*http.Response, error) {
		count++
		kind := "Received"
		if count == 2 {
			kind = "Sent"
		}
		action := "GetTotalBytes" + kind
		body, _ := io.ReadAll(req.Body)
		if req.Method != "POST" || req.URL.String() != target.String() || req.Header.Get("SOAPAction") != "\""+wanService+"#"+action+"\"" || !strings.Contains(string(body), "<u:"+action+" ") {
			t.Fatal("unexpected action")
		}
		raw := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:` + action + `Response xmlns:u="` + wanService + `"><NewTotalBytes` + kind + `>` + strconv.Itoa(count*5000) + `</NewTotalBytes` + kind + `></u:` + action + `Response></s:Body></s:Envelope>`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})
	c, err := totals(context.Background(), rt, target, false)
	if err != nil || count != 2 || c.rx != 5000 || c.tx != 10000 {
		t.Fatal(c, err)
	}
	for _, raw := range []string{"<Envelope><Body/></Envelope>", "<Envelope><Body><GetTotalBytesSentResponse><NewTotalBytesSent>0</NewTotalBytesSent></GetTotalBytesSentResponse></Body></Envelope>", strings.Repeat("X", 100<<10)} {
		broken := fakeTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})
		if _, err := totals(context.Background(), broken, target, false); err == nil {
			t.Fatal("accepted incomplete counter")
		}
	}
}

func TestFailedGatewayBackoff(t *testing.T) {
	// Invalid cached control is rejected before any outgoing request.
	r := route{name: "eth0", gateway: netip.MustParseAddr("192.168.0.1"), local: netip.MustParseAddr("192.168.0.10")}
	g := gatewayReader{current: r, control: "http://example.test/control"}
	now := time.Now()
	if _, ok := g.read(context.Background(), r, now); ok || !g.retryAt.Equal(now.Add(15*time.Minute)) || g.control != "" {
		t.Fatal("missing backoff")
	}
	g.control = "still cached"
	if _, ok := g.read(context.Background(), r, now.Add(14*time.Minute)); ok || g.control != "still cached" {
		t.Fatal("backoff ignored")
	}
	r.gateway = netip.MustParseAddr("203.0.113.1")
	if _, ok := g.read(context.Background(), r, now); ok || g.control != "" || !g.retryAt.IsZero() {
		t.Fatal("gateway change did not invalidate cache")
	}
}

func TestPacketFallback(t *testing.T) {
	now := time.Now()
	g := gatewayReader{control: "control"}
	if _, ok := g.observe(counters{rx: 1<<32 - 1, tx: 2000}, nil, now); ok || !g.packetsUntil.Equal(now.Add(retry)) || g.control == "" {
		t.Fatal("should use packets next poll")
	}
	target, _ := url.Parse("http://192.168.0.1/control")
	var count int
	rt := fakeTransport(func(req *http.Request) (*http.Response, error) {
		count++
		kind := "Received"
		if count == 2 {
			kind = "Sent"
		}
		action := "GetTotalPackets" + kind
		body, _ := io.ReadAll(req.Body)
		if req.Header.Get("SOAPAction") != "\""+wanService+"#"+action+"\"" || !strings.Contains(string(body), "<u:"+action+" ") {
			t.Fatal("unexpected action")
		}
		raw := `<Envelope><Body><` + action + `Response><NewTotalPackets` + kind + `>` + strconv.Itoa(count*5000) + `</NewTotalPackets` + kind + `></` + action + `Response></Body></Envelope>`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})
	c, err := totals(context.Background(), rt, target, true)
	if err != nil || count != 2 || c.rx != 5000 || c.tx != 10000 || !c.packets {
		t.Fatal(c, err)
	}
	if _, ok := g.observe(c, nil, now.Add(period)); !ok {
		t.Fatal("packet reading rejected")
	}
	if _, ok := g.observe(counters{}, errGateway, now.Add(2*period)); ok || !g.packetsUntil.IsZero() || g.control != "" {
		t.Fatal("broken packet service must back off")
	}
}
