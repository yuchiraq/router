package panel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"router/internal/history"
	"router/internal/securitychanges"
	"router/internal/storage"
)

func TestPrioritiesAndScope(t *testing.T) {
	low, high := 0.01, 0.5
	rows := []advisory{
		{ID: "GO-2026-1111", Level: "module", Component: "stdlib", Version: "v1", Fixed: "v2", CVEs: []string{"CVE-2026-1234"}},
		{ID: "GO-2026-1112", Level: "reachable", Component: "stdlib", Version: "v1", Fixed: "v2", CVEs: []string{"CVE-2026-1234", "CVE-2026-2000"}},
	}
	prioritize(rows, map[string]priority{"CVE-2026-1234": {EPSS: &low}, "CVE-2026-2000": {KEV: true, EPSS: &high}})
	if !rows[0].KEV || rows[0].EPSS == nil || *rows[0].EPSS != high || rows[1].KEV || *rows[1].EPSS != low {
		t.Fatal("priority mismatch")
	}
	view := hostHealth{Health: &goHealth{Projects: []goProject{{ID: "demo", Name: "Demo", Source: "/private-source", Binary: "/secret.bin", Checks: []healthCheck{{Mode: "source", State: "ok", Findings: rows}}}}}}
	groups := view.mapGroups([]*storage.Rule{{Host: "a.test", GoProject: "demo"}, {Host: "b.test", GoProject: "-"}})
	if len(groups) != 1 || groups[0].Domain != "a.test" || groups[0].Checks[0].Level != "high" || groups[0].Checks[1].Level != "info" {
		t.Fatal("invalid binding or module severity")
	}
	raw, err := json.Marshal(groups)
	if err != nil || strings.Contains(string(raw), "private-source") || strings.Contains(string(raw), "secret.bin") || !strings.Contains(string(raw), "CVE-2026-2000") {
		t.Fatal("unsafe or empty map projection")
	}
	prioritize(rows, nil)
	if rows[0].EPSS != nil || rows[0].KEV {
		t.Fatal("absent score should stay unknown")
	}
}

func TestHostChangesIgnoreIncompleteData(t *testing.T) {
	dir := t.TempDir()
	h, err := history.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	log, err := securitychanges.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	now := time.Now().UTC().Add(-time.Hour)
	view := hostHealth{Health: &goHealth{TakenAt: now, Projects: []goProject{{ID: "demo", Checks: []healthCheck{{Mode: "binary", State: "ok", Findings: []advisory{{ID: "GO-2026-1000", Component: "stdlib", Version: "v1"}}}}}}},
		Audit: &auditSnapshot{TakenAt: now, Groups: securitychanges.Facts{"ports": {"tcp/443": "stable"}}}}
	record := func(n int) {
		t.Helper()
		rows, err := view.record(context.Background(), log)
		if err != nil || len(rows) != n {
			t.Fatalf("expected %d, got %d: %v", n, len(rows), err)
		}
	}
	record(0)
	view.Health.TakenAt = now.Add(time.Minute)
	view.Health.Projects[0].Checks[0] = healthCheck{Mode: "binary", State: "error"}
	view.Audit = nil
	record(0)
	view.Health.TakenAt = now.Add(2 * time.Minute)
	view.Health.Projects[0].Checks[0].State = "ok"
	view.Audit = &auditSnapshot{TakenAt: view.Health.TakenAt, Groups: securitychanges.Facts{"ports": {"tcp/443": "stable", "tcp/80": "new"}}}
	record(2)
	record(0)
}
