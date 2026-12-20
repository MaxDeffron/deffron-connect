package openvpn

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestNRPTKeepsNamespaceAndServerOrder(t *testing.T) {
	policies := make(map[string][]string)
	addPolicy(policies, []string{".PARTNER.test.", "*.branch.test"}, []string{"192.0.2.9", "192.0.2.1", "192.0.2.9"})
	addPolicy(policies, []string{"hr.partner.test"}, []string{"2001:db8::53"})
	adapter := RawAdapterInfo{
		FriendlyName: "Demo OpenVPN", OperUp: true, IPv4Prefixes: []string{"10.0.0.2/24"},
		DNSServers: []string{"10.0.0.9", "10.0.0.1"}, DNSSuffixes: []string{"corp.test"},
	}
	st := analyzeAdapters([]RawAdapterInfo{adapter}, policies, model.DefaultSettings())
	if !slices.Equal(st.DNSServers, adapter.DNSServers) ||
		!slices.Equal(st.DomainResolvers[".partner.test"], []string{"192.0.2.9", "192.0.2.1"}) ||
		!slices.Equal(st.DomainResolvers[".hr.partner.test"], []string{"2001:db8::53"}) ||
		!slices.Contains(st.DNSSuffixes, ".branch.test") || !slices.Contains(st.RoutesCIDR, "2001:db8::53/128") {
		t.Fatalf("lost DNS policy: %+v", st)
	}
	before := Fingerprint(st)
	st.DomainResolvers[".partner.test"] = []string{"192.0.2.1", "192.0.2.9"}
	if Fingerprint(st) == before {
		t.Fatal("changed policy priority did not refresh watcher")
	}
}
