package configgen

import (
	"encoding/json"
	"slices"
	"strings"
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

func TestWorkReservationsPrecedeRegionalAndParentRules(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	s.DirectRu = true
	s.BlockForeignRuMirrors = true
	s.OpenVPN.CustomDomains = []string{"private.example.ru"}
	for _, tc := range []struct {
		name                string
		state               *OpenVPNRuntimeState
		hostname, dns, path string
	}{
		{"no_adapter", nil, "portal.private.example.ru", "reject", "reject"},
		{"disconnected", &OpenVPNRuntimeState{ReservedDomains: []string{".office.example.ru"}}, "office.example.ru", "reject", "reject"},
		{"lost_child", &OpenVPNRuntimeState{AdapterUp: true, InterfaceName: "Work", ReservedDomains: []string{".branch.example.ru"}, DNSSuffixes: []string{".example.ru"}, DNSServers: []string{"10.42.1.53"}}, "portal.branch.example.ru", "reject", "reject"},
		{"empty_policy", &OpenVPNRuntimeState{AdapterUp: true, InterfaceName: "Work", DNSServers: []string{"10.42.1.53"}, DomainResolvers: map[string][]string{".branch.example.ru": nil}}, "portal.branch.example.ru", "reject", "reject"},
		{"more_specific", &OpenVPNRuntimeState{AdapterUp: true, InterfaceName: "Work", ReservedDomains: []string{".example.ru"}, DomainResolvers: map[string][]string{".branch.example.ru": {"10.42.1.53"}}}, "portal.branch.example.ru", TagDNSOVPN, TagDirectOVPN},
		{"other_ru", nil, "unrelated.example.ru", TagDNSRu, TagDirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes(), OpenVPNState: tc.state})
			if err != nil {
				t.Fatal(err)
			}
			match := func(names []string) bool {
				for _, prefix := range names {
					zone := corporateSuffix(prefix)
					if tc.hostname == zone || strings.HasSuffix(tc.hostname, "."+zone) {
						return true
					}
				}
				return false
			}
			var dns, path string
			for _, r := range cfg.DNS.Rules {
				if match(r.DomainSuffix) {
					dns = r.Server
					if r.Action == "reject" {
						dns = "reject"
					}
					break
				}
			}
			for _, r := range cfg.Route.Rules {
				if r.Action != "resolve" && match(r.DomainSuffix) {
					path = r.Outbound
					if r.Action == "reject" {
						path = "reject"
					}
					break
				}
			}
			if dns != tc.dns || path != tc.path {
				t.Fatalf("got DNS %q and route %q", dns, path)
			}
		})
	}
}

func TestWorkDomainResolutionOnlyForMixedInbound(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	state := &OpenVPNRuntimeState{
		AdapterUp: true, InterfaceName: "Work", DNSServers: []string{"192.0.2.1"},
		DNSSuffixes: []string{".corp.test"}, RoutesCIDR: []string{"10.42.0.0/16"},
		DomainResolvers: map[string][]string{".branch.example.ru": {"192.0.2.2"}},
		ReservedDomains: []string{".example.ru"},
	}
	for _, mode := range []model.TunnelMode{model.ModeTUN, model.ModeTUNAndProxy, model.ModeSystemProxy} {
		s.Mode = mode
		cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes(), OpenVPNState: state})
		if err != nil {
			t.Fatal(err)
		}
		var names int
		for i, rule := range cfg.Route.Rules {
			if rule.Action == "resolve" {
				if !slices.Equal(rule.Inbound, []string{"mixed-in"}) || rule.Outbound != "" ||
					i+1 == len(cfg.Route.Rules) || cfg.Route.Rules[i+1].Outbound != TagDirectOVPN {
					t.Fatalf("%s: unsafe resolve rule %+v", mode, rule)
				}
			}
			if rule.Outbound != TagDirectOVPN || len(rule.DomainSuffix)+len(rule.DomainRegex) == 0 {
				continue
			}
			names++
			if i == 0 || cfg.Route.Rules[i-1].Action != "resolve" ||
				!slices.Equal(rule.DomainSuffix, cfg.Route.Rules[i-1].DomainSuffix) ||
				!slices.Equal(rule.DomainRegex, cfg.Route.Rules[i-1].DomainRegex) {
				t.Fatalf("%s: work route lacks matching resolve rule %+v", mode, rule)
			}
		}
		if names < 2 {
			t.Fatalf("%s: missing work routes", mode)
		}
	}
}
