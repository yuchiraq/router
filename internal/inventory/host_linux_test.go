package inventory

import (
	"slices"
	"testing"
)

func TestLocalBindings(t *testing.T) {
	hosts := []string{"192.0.2.1", "2001:db8::1"}
	for raw, want := range map[string][]string{
		"0.0.0.0": {"192.0.2.1"}, "::": {"2001:db8::1"}, "::ffff:192.0.2.1": {"192.0.2.1"},
		"127.0.0.1": {"127.0.0.1"}, "192.0.2.2": nil, "bad": nil,
	} {
		if got := localBindings(raw, hosts); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", raw, got, want)
		}
	}
}
