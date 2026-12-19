package configgen

import (
	"encoding/json"
	"myvpn/internal/model"
	"testing"
)

func TestProcessSelectorsAreAlternatives(t *testing.T) {
	for _, mode := range []model.PerAppMode{model.PerAppWhitelist, model.PerAppBlacklist} {
		t.Run(string(mode), func(t *testing.T) {
			s := model.DefaultSettings()
			s.OpenVPN.Enabled = true
			s.BlockWebRTC = true
			s.PerApp.Mode = mode
			s.PerApp.Targets = []model.AppTargetRule{
				{Kind: "exe", Enabled: true, Value: "demo"},
				{Kind: "exe", Enabled: true, Value: "/tools/demo"},
				{Kind: "folder", Enabled: true, Value: "/tools/suite"},
			}
			var ctx BuildContext
			applyLayer0System(&ctx, s)
			start := len(ctx.RouteRules)
			applyLayer2PerApp(&ctx, s)
			routes, blocks := 0, 0
			for i, r := range ctx.RouteRules {
				fields := 0
				for _, group := range [][]string{r.ProcessName, r.ProcessPath, r.ProcessPathRegex} {
					if len(group) > 0 {
						fields++
					}
				}
				if fields > 1 {
					t.Errorf("process alternatives incorrectly require simultaneous matches: %+v", r)
				}
				if i < start {
					continue
				}
				if fields == 0 {
					t.Fatal("unconditional per-app rule")
				}
				if r.Action == "reject" && len(r.Protocol) == 1 && r.Protocol[0] == "stun" && routes == 0 {
					blocks++
					continue
				}
				if mode == model.PerAppWhitelist && r.Outbound != TagProxySelect || mode == model.PerAppBlacklist && r.Outbound != TagDirect {
					t.Fatalf("wrong destination %+v", r)
				}
				routes++
			}
			if routes != 3 || (mode == model.PerAppWhitelist && blocks != 3) || (mode == model.PerAppBlacklist && blocks != 0) {
				t.Fatalf("routes=%d, guards=%d", routes, blocks)
			}
			b, err := BuildJSON(BuildInput{Settings: s, Nodes: sampleNodes()})
			if err != nil {
				t.Fatal(err)
			}
			validateWithSingBoxBinary(t, b)
		})
	}
}

func TestResolverAddressPreservesPort(t *testing.T) {
	s := model.DefaultSettings()
	s.RemoteDNS = "https://[2001:db8::a]:8443/custom-path"
	s.DirectDNS = "udp://192.0.2.10:5053"
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()})
	if err != nil {
		t.Fatal(err)
	}
	remote, direct := cfg.DNS.Servers[0], cfg.DNS.Servers[1]
	if remote["server_port"] != uint16(8443) || remote["server"] != "2001:db8::a" || remote["path"] != "/custom-path" || remote["domain_resolver"] != nil || direct["server_port"] != uint16(5053) {
		t.Fatalf("incorrect DNS settings: %v", cfg.DNS.Servers)
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validateWithSingBoxBinary(t, b)
}

func TestRejectInvalidEndpoints(t *testing.T) {
	for _, addr := range []string{"tls://192.0.2.1:0", "udp://192.0.2.1:65536", "https://:443", "https://192.0.2.1:bad"} {
		s := model.DefaultSettings()
		s.RemoteDNS = addr
		if _, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()}); err == nil {
			t.Errorf("accepted invalid resolver %s", addr)
		}
	}
	s := model.DefaultSettings()
	s.MixedPort = s.ClashAPIPort
	if _, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()}); err == nil {
		t.Error("proxy and API cannot listen on the same port")
	}
}

func TestDNSRejectHasNoRouteOnlyFields(t *testing.T) {
	s := model.DefaultSettings()
	s.CustomRules = []model.CustomRule{
		{Enabled: true, Match: "domain", Value: "blocked.example", Outbound: "block"},
		{Enabled: true, Match: "domain_suffix", Value: "example.org", Outbound: "block"},
	}
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range cfg.DNS.Rules {
		if r.Action == "reject" {
			count++
			if r.Server != "" || r.Strategy != "" {
				t.Fatal("reject must not specify a DNS resolver or strategy")
			}
		}
	}
	if count < 2 {
		t.Fatal("missing reject rules")
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	validateWithSingBoxBinary(t, b)
}
