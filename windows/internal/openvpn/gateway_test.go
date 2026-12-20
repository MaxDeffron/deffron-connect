package openvpn

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"myvpn/internal/configgen"
)

func TestGatewayRefreshAndFingerprint(t *testing.T) {
	const host = "node.example"
	gatewayIPCache.Delete(host)
	defer gatewayIPCache.Delete(host)
	calls := 0
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		calls++
		if calls > 1 {
			return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, nil
	}
	now := time.Now()
	first := resolveGateway(t.Context(), host, now, lookup)
	if !slices.Equal(first, []string{"192.0.2.1/32", "2001:db8::1/128"}) {
		t.Fatal(first)
	}
	resolveGateway(t.Context(), host, now.Add(time.Minute), lookup)
	if calls != 1 {
		t.Fatal("cache missed")
	}
	next := resolveGateway(t.Context(), host, now.Add(6*time.Minute), lookup)
	if calls != 2 {
		t.Fatal("cache never refreshed")
	}
	for _, up := range []bool{false, true} {
		st := configgen.OpenVPNRuntimeState{AdapterUp: up, GatewayIPs: first}
		before := Fingerprint(&st)
		st.GatewayIPs = next
		if Fingerprint(&st) == before {
			t.Fatal("gateway change ignored", up)
		}
	}
	for _, raw := range []string{"2001:db8::1", "[2001:db8::1]:443", "https://[2001:db8::1]/auth"} {
		if cleanHost(raw) != "2001:db8::1" {
			t.Fatal(raw)
		}
	}
}
