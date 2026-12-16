package panel

import (
	"router/internal/inventory"
	"testing"
	"time"
)

func TestMapDomainScopeAndAge(t *testing.T) {
	now := time.Now().UTC()
	routes := []mapRoute{{Host: "a.example.co.uk"}, {Host: "tenant.github.io"}, {Host: "192.0.2.1"}}
	h := &Handler{reviews: &reviewMonitor{last: &reviewSnapshot{
		History: []reviewTotals{{At: now}},
		certificateNames: []inventory.CertificateName{
			{Route: "a.example.co.uk", Name: "app.example.co.uk"},
			{Route: "tenant.github.io", Name: "*.tenant.github.io"},
			{Route: "removed.test", Name: "demo.removed.test"},
		},
	}}}
	roots, certs := h.mapDomains(routes, nil, now)
	if len(roots) != 4 || len(certs) != 2 || roots["app.example.co.uk"] != "example.co.uk" || roots["*.tenant.github.io"] != "tenant.github.io" || roots["192.0.2.1"] != "" || roots["demo.removed.test"] != "" {
		t.Fatal(roots, certs)
	}
	if _, certs = h.mapDomains(routes, nil, now.Add(31*time.Minute)); len(certs) != 0 {
		t.Fatal("expired", certs)
	}
	if _, certs = h.mapDomains(routes[1:], nil, now); len(certs) != 1 || certs[0].Route != "tenant.github.io" {
		t.Fatal("removed", certs)
	}
	h.reviews = nil
	if roots, certs = h.mapDomains(routes, nil, now); len(roots) != 2 || len(certs) != 0 {
		t.Fatal(roots, certs)
	}
}
