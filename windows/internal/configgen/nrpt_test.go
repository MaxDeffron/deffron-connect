package configgen

import (
	"encoding/json"
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestNRPTUsesMostSpecificPolicyBeforeAdapter(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	s.DPI.Enabled = true
	s.DirectRu = true
	s.CustomRules = []model.CustomRule{{Enabled: true, Match: "domain", Value: "private.example", Outbound: "direct"}}
	st := &OpenVPNRuntimeState{
		AdapterUp: true, InterfaceName: "OpenVPN", DNSServers: []string{"10.0.0.9", "10.0.0.1"},
		DNSSuffixes: []string{".corp.test"},
		DomainResolvers: map[string][]string{
			".corp.test":      {"192.0.2.9"},
			"*.hr.corp.test.": {"192.0.2.10", "192.0.2.1"},
		},
	}
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes(), OpenVPNState: st})
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.DNS.Rules
	if len(r) < 10 || r[1].Action != "evaluate" || !slices.Equal(r[1].DomainSuffix, []string{"hr.corp.test"}) ||
		r[1].Server != "dns-ovpn-3" || len(r[1].DomainRegex) != 0 || r[4].Action != "route" ||
		r[4].Server != "dns-ovpn-4" || r[5].Server != "dns-ovpn-5" || !slices.Equal(r[5].DomainSuffix, []string{"corp.test"}) ||
		r[6].Server != TagDNSOVPN || len(r[6].DomainRegex) == 0 || r[9].Server != "dns-ovpn-2" {
		t.Fatalf("incorrect order or suffix matching: %+v", r)
	}
	if cfg.DNS.Strategy != string(model.StrategyIPv4Only) || slices.ContainsFunc(r, func(rule DNSRule) bool { return rule.Strategy != "" }) {
		t.Fatal("response evaluation requires one global DNS strategy")
	}
	if !slices.ContainsFunc(cfg.Route.Rules, func(rule RouteRule) bool {
		return rule.Outbound == TagDirectOVPN && slices.Contains(rule.DomainSuffix, "corp.test") && slices.Contains(rule.DomainSuffix, "hr.corp.test")
	}) {
		t.Fatal("missing corporate apex and suffix routes")
	}
	for i, ip := range []string{"10.0.0.9", "10.0.0.1", "192.0.2.10", "192.0.2.1", "192.0.2.9"} {
		server := cfg.DNS.Servers[i+2]
		if server["server"] != ip || server["detour"] != TagDirectOVPN {
			t.Fatal(server)
		}
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validateWithSingBoxBinary(t, data)
}

func TestNRPTWithoutAdapterResolversRejectsOtherCorporateNames(t *testing.T) {
	ctx := &BuildContext{}
	suffixes := corporateDNS(ctx, model.DefaultSettings(), &OpenVPNRuntimeState{
		DNSSuffixes: []string{".corp.test"}, DomainResolvers: map[string][]string{".partner.test": {"192.0.2.1"}},
	})
	if !slices.Contains(suffixes, "corp.test") || !slices.Contains(suffixes, "partner.test") {
		t.Fatal(suffixes)
	}
	r := ctx.DNSRules
	if len(r) != 3 || r[1].Server != TagDNSOVPN || !slices.Equal(r[1].DomainSuffix, []string{"partner.test"}) ||
		r[2].Action != "reject" || len(r[2].DomainRegex) == 0 || !slices.Contains(r[2].DomainSuffix, "corp.test") {
		t.Fatal(r)
	}
}
