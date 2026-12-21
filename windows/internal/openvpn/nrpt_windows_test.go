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
		FriendlyName: "Demo OpenVPN", Description: "OpenVPN Data Channel Offload", OperUp: true, IPv4Prefixes: []string{"10.0.0.2/24"},
		RoutesCIDR: []string{"192.0.2.0/24", "2001:db8::/64"},
		DNSServers: []string{"10.0.0.9", "10.0.0.1"}, DNSSuffixes: []string{"corp.test"},
	}
	st := AnalyzeSnapshot([]RawAdapterInfo{adapter}, policies, model.DefaultSettings())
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

func TestNRPTRequiresEvidenceFromSelectedAdapter(t *testing.T) {
	a := RawAdapterInfo{
		FriendlyName: "Office", Description: "TAP-Windows Adapter V9 for OpenVPN Connect",
		OperUp: true, IPv4Prefixes: []string{"10.0.6.8/24"},
		RoutesCIDR: []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "192.0.2.0/24"},
		DNSServers: []string{"10.10.10.8"},
	}
	policies := map[string][]string{
		".assigned.test": {"10.10.10.8"},
		".route.test":    {"192.0.2.9", "203.0.113.1", "192.0.2.1"},
		".subnet.test":   {"10.0.6.1"},
		".foreign.test":  {"198.51.100.53", "10.50.50.5"},
		".empty.test":    nil,
		".":              {"10.0.6.2"},
	}
	s := model.DefaultSettings()
	s.OpenVPN.CustomCIDRs = []string{"10.50.50.0/24"}
	st := AnalyzeSnapshot([]RawAdapterInfo{a}, policies, s)
	if len(st.DomainResolvers) != 3 ||
		!slices.Equal(st.DomainResolvers[".assigned.test"], []string{"10.10.10.8"}) ||
		!slices.Equal(st.DomainResolvers[".route.test"], []string{"192.0.2.9", "192.0.2.1"}) ||
		!slices.Equal(st.DomainResolvers[".subnet.test"], []string{"10.0.6.1"}) {
		t.Fatalf("wrong resolver scope: %v", st.DomainResolvers)
	}
	if !slices.Equal(st.DNSSuffixes, []string{".assigned.test", ".route.test", ".subnet.test"}) {
		t.Fatalf("unrelated namespace captured: %v", st.DNSSuffixes)
	}
	for _, bad := range []string{"198.51.100.53/32", "10.50.50.5/32", "203.0.113.1/32", "10.0.6.2/32"} {
		if slices.Contains(st.RoutesCIDR, bad) {
			t.Errorf("added unrelated resolver host route %s", bad)
		}
	}
}

func TestKnownWorkPolicyLosingResolversCannotFallThrough(t *testing.T) {
	a := RawAdapterInfo{
		FriendlyName: "Office", Description: "OpenVPN Data Channel Offload",
		OperUp: true, IPv4Prefixes: []string{"10.6.0.2/24"},
		DNSServers: []string{"10.6.0.9"}, DNSSuffixes: []string{"office.test"},
	}
	s := model.DefaultSettings()
	s.OpenVPN.CustomDomains = []string{"portal.branch.test", "external.test"}
	policies := map[string][]string{
		".branch.test":          {"10.6.0.5"},
		".private.branch.test":  nil,
		".isolated.office.test": {"203.0.113.88"},
		".external.test":        nil,
		".unrelatedoffice.test": nil,
	}
	st := AnalyzeSnapshot([]RawAdapterInfo{a}, policies, s)
	for _, key := range []string{".private.branch.test", ".isolated.office.test", ".external.test"} {
		if servers, ok := st.DomainResolvers[key]; !ok || len(servers) != 0 {
			t.Fatalf("lost empty rule for %s: %v", key, st.DomainResolvers)
		}
	}
	if len(st.DomainResolvers) != 4 || !slices.Equal(st.DomainResolvers[".branch.test"], []string{"10.6.0.5"}) {
		t.Fatalf("unrelated rule claimed or functional parent policy shadowed: %v", st.DomainResolvers)
	}
}
