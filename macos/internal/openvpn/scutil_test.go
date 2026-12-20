package openvpn

import (
	"slices"
	"testing"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

func TestScopedDNSKeepsInterfaceZoneAndPriority(t *testing.T) {
	dns := ParseDarwinScutilDNS(`
resolver #1
  domain : corp.test
  nameserver[0] : 10.0.0.10
  if_index : 5 (en0)
resolver #2
  domain : corp.test
  nameserver[0] : 10.0.0.11
  if_index : 19 (utun5)
resolver #3
  domain : unrelated.test
  nameserver[0] : 10.0.0.12
resolver #4
  search domain[0] : main.test
  nameserver[0] : 192.0.2.9
  nameserver[1] : 192.0.2.1
  if_index : 18 (utun4)
resolver #5
  domain : .CORP.test.
  nameserver[0] : 192.0.2.53
  if_index : 18 (utun4)
  order : 60000
resolver #6
  domain : corp.test
  nameserver[0] : 192.0.2.99
  nameserver[1] : 192.0.2.53
  if_index : 18
  order : 50000
resolver #7
  domain : child.corp.test
  nameserver[0] : 2001:db8::53
  if_index : 18 (utun4)
resolver #8
  domain : stale.test
  nameserver[0] : 10.0.0.13
  if_index : 19 (utun4)
resolver #9
  domain : local
  nameserver[0] : 10.0.0.14
  if_index : 18 (utun4)
`, map[int]string{5: "en0", 18: "utun4", 19: "utun5"})
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	s.OpenVPN.AdapterName = "utun4"
	var adapters []RawAdapterInfo
	for _, iface := range []string{"en0", "utun5", "utun4"} {
		d := dns[iface]
		adapters = append(adapters, RawAdapterInfo{
			FriendlyName: iface, OperUp: true, IPv4Prefixes: []string{"10.88.0.2/32"},
			DNSServers: d.Servers, DNSSuffixes: d.Suffixes, DomainResolvers: d.DomainResolvers,
		})
	}
	st := AnalyzeAdapters(adapters, s)
	if !slices.Equal(st.DNSServers, []string{"192.0.2.9", "192.0.2.1"}) ||
		!slices.Equal(st.DNSSuffixes, []string{".child.corp.test", ".corp.test", ".main.test"}) ||
		!slices.Equal(st.DomainResolvers[".corp.test"], []string{"192.0.2.99", "192.0.2.53"}) ||
		!slices.Equal(st.DomainResolvers[".child.corp.test"], []string{"2001:db8::53"}) ||
		len(st.DomainResolvers) != 2 || !slices.Contains(st.RoutesCIDR, "2001:db8::53/128") ||
		len(st.RoutesCIDR) != 6 {
		t.Fatalf("unrelated or missing resolver: %+v", st)
	}
	cfg, err := configgen.BuildStruct(configgen.BuildInput{
		Settings: s, OpenVPNState: st,
		Nodes: []model.Node{{Protocol: model.ProtoSOCKS, Tag: "test", Server: "192.0.2.25", Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	servers := map[string]string{}
	for _, server := range cfg.DNS.Servers {
		if server["detour"] == configgen.TagDirectOVPN {
			servers[server["tag"].(string)] = server["server"].(string)
		}
	}
	rules := cfg.DNS.Rules
	if len(servers) != 5 || len(rules) < 10 || rules[0].Server != configgen.TagDNSDirect ||
		!slices.Equal(rules[1].DomainSuffix, []string{"child.corp.test"}) || servers[rules[1].Server] != "2001:db8::53" ||
		!slices.Equal(rules[2].DomainSuffix, []string{"corp.test"}) || rules[2].Action != "evaluate" || servers[rules[2].Server] != "192.0.2.99" ||
		rules[5].Action != "route" || servers[rules[5].Server] != "192.0.2.53" || servers[rules[6].Server] != "192.0.2.9" ||
		servers[rules[9].Server] != "192.0.2.1" || !slices.Contains(rules[9].DomainSuffix, "main.test") {
		t.Fatalf("DNS policy precedence: %+v, %+v", rules, servers)
	}
	if !slices.ContainsFunc(cfg.Route.Rules, func(rule configgen.RouteRule) bool {
		return rule.Outbound == configgen.TagDirectOVPN && slices.Contains(rule.DomainSuffix, "corp.test")
	}) {
		t.Fatal("corporate apex route missing")
	}
	before := Fingerprint(st)
	st.DomainResolvers[".corp.test"] = []string{"192.0.2.53", "192.0.2.99"}
	if before == Fingerprint(st) {
		t.Fatal("watcher ignored changed resolver priority")
	}
}

func TestZoneOnlyResolverDoesNotBecomeDefault(t *testing.T) {
	d := ParseDarwinScutilDNS(`
resolver #1
  domain : test.invalid
  nameserver[0] : 192.0.2.7
  if_index : 19 (utun5)
`, nil)["utun5"]
	if len(d.Servers) != 0 || !slices.Equal(d.DomainResolvers[".test.invalid"], []string{"192.0.2.7"}) {
		t.Fatalf("supplemental resolver leaked into defaults: %+v", d)
	}
}
