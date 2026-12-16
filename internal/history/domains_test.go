package history

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestLatestDomainsOneObservationPerName(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "history"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	when := now.Add(-time.Hour)
	// Two reports can finish a nanosecond apart. Neither an imported report
	// nor a ban of a formerly associated address can replace the observation.
	for _, e := range []Event{
		{At: when.Add(-time.Nanosecond), Kind: "check", Domain: "api.example.test", IP: "192.0.2.1"},
		{At: when, Kind: "check", Domain: "api.example.test", IP: "192.0.2.2"},
		{At: when, Kind: "dns", Domain: "api.example.test", IP: "2001:db8::1"},
		{At: when, Kind: "dns", Domain: "api.example.test", IP: "192.0.2.2"},
		{At: when, Kind: "dns", Domain: "api.example.test", IP: "192.0.2.3", Imported: true},
		{At: now, Kind: "check", Domain: "api.example.test", IP: "192.0.2.4", Imported: true},
		{At: now, Kind: "dns", Domain: "external.test", IP: "192.0.2.5", Imported: true},
		{At: now, Kind: "check", IP: "192.0.2.6"},
		{At: now, Kind: "manual", IP: "192.0.2.1"},
		{At: now.Add(-retention + time.Hour), Kind: "check", IP: "192.0.2.7", Domain: "old.test"},
	} {
		s.Record(e)
	}
	// Advance the read clock past the old report, before hourly cleanup.
	got, err := s.LatestDomains(t.Context(), now.Add(2*time.Hour))
	want := []DomainSnapshot{{Domain: "api.example.test", FinishedAt: when, Addresses: []string{"192.0.2.2", "2001:db8::1"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, error %v", got, err)
	}
}

func TestLatestDomainsLimitKeepsEntireAddressSet(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "history"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	for i := 0; i <= DomainLimit; i++ {
		e := Event{At: now.Add(-time.Duration(i) * time.Minute), Domain: fmt.Sprintf("host%d.example.test", i), IP: "192.0.2.1", Kind: "check"}
		s.Record(e)
		e.IP, e.Kind = "2001:db8::1", "dns"
		s.Record(e)
	}
	got, err := s.LatestDomains(t.Context(), now)
	if err != nil || len(got) != DomainLimit {
		t.Fatalf("names %d, error %v", len(got), err)
	}
	for i, row := range got {
		if row.Domain != fmt.Sprintf("host%d.example.test", i) || len(row.Addresses) != 2 {
			t.Fatalf("row %d: %+v", i, row)
		}
	}
}
