package dpi

import (
	"slices"
	"testing"
)

func TestExcludedServerPrefixes(t *testing.T) {
	got := serverPrefixes([]string{"198.51.100.1", "::ffff:198.51.100.1", "2001:db8::1", "2001:db8::1/128", "invalid/32", "2001:db8:1::123/64"})
	if !slices.Equal(got, []string{"198.51.100.1/32", "2001:db8::1/128", "2001:db8:1::/64"}) {
		t.Fatal(got)
	}
}
