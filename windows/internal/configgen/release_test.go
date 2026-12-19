package configgen

import (
	"encoding/json"
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestCorporateResolversInOrder(t *testing.T) {
	s := model.DefaultSettings()
	s.DomainStrategy = model.StrategyAsIs
	s.OpenVPN.Enabled = true
	st := &OpenVPNRuntimeState{AdapterUp: true, InterfaceName: "OpenVPN", DNSServers: []string{"192.0.2.9", "192.0.2.1", "192.0.2.9"}, DNSSuffixes: []string{".corp.test"}}
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes(), OpenVPNState: st})
	if err != nil {
		t.Fatal(err)
	}
	servers := cfg.DNS.Servers
	if len(servers) < 4 || servers[2]["server"] != "192.0.2.9" || servers[3]["server"] != "192.0.2.1" {
		t.Fatal(servers)
	}
	r := cfg.DNS.Rules
	if len(r) < 5 || r[0].Server != TagDNSDirect || r[1].Action != "evaluate" || r[1].Server != TagDNSOVPN || r[2].ResponseCode != "NOERROR" || r[3].ResponseCode != "NXDOMAIN" || r[4].Server != TagDNSOVPN+"-2" || r[4].Action != "route" || !slices.Contains(r[4].DomainSuffix, "corp.test") || len(r[4].DomainRegex) == 0 {
		t.Fatal(r)
	}
	for _, v := range r {
		if v.Strategy == "as_is" {
			t.Fatal("inconsistent strategy normalization")
		}
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validateWithSingBoxBinary(t, data)
}

func TestExplicitPolicyPrecedesApps(t *testing.T) {
	for _, mode := range []model.PerAppMode{model.PerAppBlacklist, model.PerAppWhitelist} {
		s := model.DefaultSettings()
		s.PerApp.Mode = mode
		s.PerApp.Targets = []model.AppTargetRule{{Enabled: true, Kind: "exe", Value: "demo"}}
		s.CustomRules = []model.CustomRule{
			{Enabled: true, Match: "domain_suffix", Value: "example.test", Outbound: "proxy"},
			{Enabled: true, Match: "domain", Value: "blocked.example.test", Outbound: "block"},
		}
		cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DNS.Servers[1]["type"] != "https" || cfg.Route.DefaultDomainResolver.Server != TagDNSDirect {
			t.Fatal("unencrypted bootstrap")
		}
		if cfg.DNS.Rules[0].Action != "reject" || cfg.DNS.Rules[1].Server != TagDNSRemote {
			t.Fatal(cfg.DNS.Rules)
		}
		rules := cfg.Route.Rules
		first := slices.IndexFunc(rules, func(r RouteRule) bool {
			return slices.Contains(r.Domain, "blocked.example.test") && r.Action == "reject"
		})
		proxy := slices.IndexFunc(rules, func(r RouteRule) bool {
			return slices.Contains(r.DomainSuffix, "example.test") && r.Outbound == TagProxySelect
		})
		app := slices.IndexFunc(rules, func(r RouteRule) bool { return slices.Contains(r.ProcessName, "demo") })
		if first < 0 || first >= proxy || proxy >= app {
			t.Fatalf("%s: block=%d allow=%d app=%d", mode, first, proxy, app)
		}
	}
}

func TestExplicitDiscordChoiceBeatsAutomaticDPI(t *testing.T) {
	s := model.DefaultSettings()
	s.DPI.Enabled = true
	s.PerApp.Mode = model.PerAppWhitelist
	s.PerApp.Targets = []model.AppTargetRule{{Enabled: true, Kind: "exe", Value: "Discord.exe"}}
	s.CustomRules = []model.CustomRule{{Enabled: true, Match: "domain", Value: "discord.com", Outbound: "block"}}
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()})
	if err != nil {
		t.Fatal(err)
	}
	rules := cfg.Route.Rules
	block := slices.IndexFunc(rules, func(r RouteRule) bool { return slices.Contains(r.Domain, "discord.com") && r.Action == "reject" })
	app := slices.IndexFunc(rules, func(r RouteRule) bool {
		return slices.Contains(r.ProcessName, "Discord.exe") && r.Outbound == TagProxySelect
	})
	dpi := slices.IndexFunc(rules, func(r RouteRule) bool {
		return slices.Contains(r.ProcessName, "Discord.exe") && r.Outbound == TagDirect
	})
	if block < 0 || block >= app || app >= dpi || cfg.DNS.Rules[0].Action != "reject" {
		t.Fatalf("block %d app %d dpi %d", block, app, dpi)
	}
}

func TestDirectResolverDoesNotBootstrapItself(t *testing.T) {
	for _, address := range []string{"https://dns.example/dns-query", "dns.example", "http://192.0.2.1", "tls://user@192.0.2.1"} {
		if _, err := DirectDNSServer(address); err == nil {
			t.Errorf("accepted invalid bootstrap %s", address)
		}
	}
	for _, address := range []string{"local", "https://1.1.1.1/dns-query", "tls://[2001:db8::1]:853", "udp://192.0.2.1:53"} {
		if _, err := DirectDNSServer(address); err != nil {
			t.Error(address, err)
		}
	}
}
