package scenarios

import (
	"encoding/json"
	"strings"
	"testing"

	"net-dpi-emulator/internal/myvpnaudit"
	"net-dpi-emulator/internal/sim"
)

func TestOpenVPNExclusionNeedsWindowsRoute(t *testing.T) {
	host := sim.DefaultUserPCTopology()
	m := &sim.SingBoxModel{Enabled: true, HasTUN: true, TUNExcluded: []string{"10.42.0.0/16"}, RouteFinal: "proxy-select"}
	eng := sim.Engine{Host: host, SingBox: m}
	req := sim.FlowRequest{Network: "tcp", DestIPv4: "10.42.2.20", DestPort: 443, PreResolved: true, ExpectPath: "os-openvpn"}
	for _, tc := range []struct {
		routes []string
		tap    int
		want   bool
	}{
		{nil, 24, false}, {[]string{"10.43.0.0/16"}, 24, false},
		{[]string{"10.42.0.0/16"}, 0, false}, {[]string{"10.42.0.0/16"}, 11, false},
		{[]string{"10.42.0.0/16"}, 24, true},
	} {
		eng.Host.OpenVPNRoutes, eng.Host.OpenVPNTapIfIdx = tc.routes, tc.tap
		tr := eng.TraceFlow(req)
		ok, _ := EvaluateVerdict(tr)
		if ok != tc.want || (ok && tr.EgressIfIdx != tc.tap) {
			t.Fatal(tc, tr)
		}
	}
	m.TUNExcluded = nil
	if ok, _ := EvaluateVerdict(eng.TraceFlow(req)); ok {
		t.Fatal("accepted a missing TUN exclusion")
	}
}

func TestExpectedRoutesComeFromSettings(t *testing.T) {
	for _, tt := range []struct {
		name                   string
		dpi, bypass, ru, block bool
		want                   []string
	}{
		{"all through VPN", false, true, false, true, []string{"vpn", "vpn", "vpn", "vpn", "vpn", "vpn", "vpn"}},
		{"ru direct", false, true, true, false, []string{"vpn", "vpn", "vpn", "direct", "direct", "vpn", "vpn"}},
		{"block mirrors", false, true, true, true, []string{"vpn", "vpn", "vpn", "reject", "direct", "vpn", "vpn"}},
		{"DPI enabled without bypass", true, false, false, false, []string{"vpn", "vpn", "vpn", "vpn", "vpn", "vpn", "vpn"}},
		{"DPI enabled with bypass", true, true, true, true, []string{"direct+dpi", "direct+dpi", "vpn", "reject", "direct", "direct+dpi", "direct+dpi"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// A missing route must fail instead of changing the expectation.
			snap := myvpnaudit.Snapshot{YouTubeInDPI: true, DiscordInDPI: true, SingBox: &sim.SingBoxModel{Enabled: true, HasTUN: true, RouteFinal: "proxy-select", DNSFinal: "dns-remote"}}
			st := &snap.State.Settings
			st.DirectRu, st.BlockForeignRuMirrors = tt.ru, tt.block
			st.DPI.Enabled, st.DPI.BypassVPNForDPI = tt.dpi, tt.bypass
			flows := BuildUserHybridSuite(OptionsFromSnapshot(&snap))
			if len(flows) != len(tt.want) {
				t.Fatalf("got %d flows", len(flows))
			}
			engine := sim.Engine{Host: sim.DefaultUserPCTopology(), SingBox: snap.SingBox}
			for i, f := range flows {
				want := tt.want[i]
				if f.ExpectPath != want || f.ExpectZeroDPI != (want != "direct+dpi") {
					t.Fatalf("%s: path %s zeroDPI %v, want %s", f.Name, f.ExpectPath, f.ExpectZeroDPI, want)
				}
				if passed, _ := EvaluateVerdict(engine.TraceFlow(f)); passed != (want == "vpn") {
					t.Fatalf("%s: missing rule was not detected", f.Name)
				}
			}
		})
	}
}

func TestWindowsPerAppTargetsAndOverrides(t *testing.T) {
	var snap myvpnaudit.Snapshot
	err := json.Unmarshal([]byte(`{"settings":{
		"per_app":{"mode":"blacklist","targets":[
			{"enabled":true,"kind":"folder","value":"C:/Program Files (x86)/Steam/steamapps/common/RocketLeague/"},
			{"enabled":true,"kind":"exe","value":"FIREFOX.EXE"},
			{"enabled":true,"name":"Deadlock","kind":"folder","value":"C:/Games/Dead"},
			{"enabled":false,"kind":"exe","value":"project8.exe"}
		]},
		"dpi":{"enabled":true,"bypass_vpn_for_dpi":true,"game_filter":"all"},
		"rule_overrides":{"disabled_builtins":{"dpi_discord":["discord.media"]}}
	}}`), &snap.State)
	if err != nil {
		t.Fatal(err)
	}
	snap.GamesInDPI, snap.DiscordInDPI = true, true
	opts := OptionsFromSnapshot(&snap)
	if !opts.RocketLeagueInApp || !opts.FirefoxDirect || opts.DeadlockInApp {
		t.Fatalf("incorrect application selection %+v", opts)
	}
	for _, f := range BuildUserHybridSuite(opts) {
		switch f.Domain {
		case "gateway.discord.gg", "psynet.gg", "discord.com":
			if f.ExpectPath != "direct+dpi" {
				t.Fatalf("wrong direct path %+v", f)
			}
		case "finland1024.discord.media":
			if f.ExpectPath != "vpn" || !f.ExpectZeroDPI {
				t.Fatalf("individual override ignored %+v", f)
			}
		}
	}
	snap.State.Settings.PerApp.Mode = "whitelist"
	for _, f := range BuildUserHybridSuite(OptionsFromSnapshot(&snap)) {
		if f.ProcessPath == rocketLeaguePath && f.ExpectPath != "vpn" || f.ProcessPath == chromePath && f.ExpectPath != "direct" {
			t.Fatalf("whitelist failed %+v", f)
		}
	}
}

func TestExpectedBlockCannotHideOtherFailures(t *testing.T) {
	engine := sim.Engine{
		Host:    sim.DefaultUserPCTopology(),
		SingBox: &sim.SingBoxModel{Enabled: true, HasTUN: true, RouteFinal: "direct", DNSFinal: "dns-remote"},
	}
	f := sim.FlowRequest{ProcessName: "firefox.exe", Domain: "www.youtube.com", Network: "tcp", DestIPv4: "203.0.113.1", DestPort: 443, ExpectPath: expectedYouTubeBlock, ExpectZeroDPI: true}
	tr := engine.TraceFlow(f)
	if passed, reason := EvaluateVerdict(tr); !passed || len(tr.Warnings) != 1 || !strings.HasPrefix(tr.Warnings[0], "GEO_DNS_CDN_MISMATCH:") {
		t.Fatalf("expected direct block with warning: %+v %s", tr, reason)
	}
	for name, mutate := range map[string]func(*sim.FlowTrace){
		"VPN":               func(tr *sim.FlowTrace) { tr.SingBoxOutbound = "proxy-select" },
		"reject":            func(tr *sim.FlowTrace) { tr.SingBoxOutbound = "reject" },
		"other issue":       func(tr *sim.FlowTrace) { tr.Issues = append(tr.Issues, "UNEXPECTED_FAILURE") },
		"no provider block": func(tr *sim.FlowTrace) { tr.Issues = nil },
		"delivered":         func(tr *sim.FlowTrace) { tr.DeliveredOK = true },
		"tun":               func(tr *sim.FlowTrace) { tr.TunCapturedByDPI = true },
		"physical":          func(tr *sim.FlowTrace) { tr.PhysicalMatchedDPI = true },
	} {
		t.Run(name, func(t *testing.T) {
			bad := tr
			mutate(&bad)
			if pass, _ := EvaluateVerdict(bad); pass {
				t.Fatalf("false pass for %+v", bad)
			}
		})
	}
}

func TestUnknownOutboundOrExpectationFails(t *testing.T) {
	for _, out := range []string{"", "direct", "direct-ovpn", "unrecognized"} {
		tr := sim.FlowTrace{Flow: sim.FlowRequest{ExpectPath: "vpn"}, DeliveredOK: true, SingBoxOutbound: out}
		if pass, _ := EvaluateVerdict(tr); pass {
			t.Fatalf("%q treated as VPN", out)
		}
	}
	for _, expected := range []string{"", "bad", "reject"} {
		tr := sim.FlowTrace{Flow: sim.FlowRequest{ExpectPath: expected}, DeliveredOK: true, SingBoxOutbound: "reject"}
		if pass, _ := EvaluateVerdict(tr); pass {
			t.Fatalf("false pass %+v", tr)
		}
	}
}

func TestCorrectRouteCannotHideWrongDNS(t *testing.T) {
	snap := myvpnaudit.Snapshot{}
	first := BuildUserHybridSuite(OptionsFromSnapshot(&snap))[0]
	eng := sim.Engine{
		Host:    sim.DefaultUserPCTopology(),
		SingBox: &sim.SingBoxModel{Enabled: true, HasTUN: true, RouteFinal: "proxy-select", DNSFinal: "dns-direct"},
	}
	tr := eng.TraceFlow(first)
	if ok, reason := EvaluateVerdict(tr); ok || !strings.Contains(reason, "UNEXPECTED_DNS_SERVER") {
		t.Fatalf("VPN route hid wrong DNS: %+v", tr)
	}
	snap.State.Settings.EnableFakeDNS = true
	first = BuildUserHybridSuite(OptionsFromSnapshot(&snap))[0]
	eng.SingBox.DNSFinal = "dns-fake"
	if ok, reason := EvaluateVerdict(eng.TraceFlow(first)); !ok {
		t.Fatalf("unexpected failure with fake DNS: %s", reason)
	}
}

func TestRemoteDNSForDPIOnly(t *testing.T) {
	snap := myvpnaudit.Snapshot{YouTubeInDPI: true, DiscordInDPI: true, GamesInDPI: true}
	err := json.Unmarshal([]byte(`{"settings":{
		"dpi":{"enabled":true,"bypass_vpn_for_dpi":true,"use_remote_dns":true,"custom_domains":["dpi.example"]},
		"custom_rules":[{"enabled":true,"match":"domain","value":"direct.example","outbound":"direct"}],
		"direct_ru":true
	}}`), &snap.State)
	if err != nil {
		t.Fatal(err)
	}
	type check struct {
		domain, process, server string
		dpiDNS                  bool
	}
	checkDNS := func(c check) sim.FlowRequest {
		t.Helper()
		f := sim.FlowRequest{Domain: c.domain, ProcessPath: c.process, Network: "tcp", DestPort: 443, L7Proto: "tls", DestIPv4: "203.0.113.11"}
		OptionsFromSnapshot(&snap).applyExpectations(&f)
		if f.ExpectDNS != c.server || f.RemoteDNSForDPI != c.dpiDNS {
			t.Fatalf("%s: DNS %q, opt-in %t, want %q, %t", f.Domain, f.ExpectDNS, f.RemoteDNSForDPI, c.server, c.dpiDNS)
		}
		return f
	}
	for _, c := range []check{
		{"psynet.gg", rocketLeaguePath, "dns-remote", true},
		{"www.youtube.com", chromePath, "dns-remote", true},
		{"gateway.discord.gg", discordPath, "dns-remote", true},
		{"direct.example", chromePath, "dns-direct", false},
		{"mail.yandex.ru", chromePath, "dns-ru", false},
		{"", rocketLeaguePath, "", false},
	} {
		checkDNS(c)
	}
	f := checkDNS(check{"dpi.example", chromePath, "dns-remote", true})
	wm, err := sim.LoadWinwsFromArgs("test", []string{"--wf-iface=11", "--wf-tcp=443", "--filter-tcp=443", "--dpi-desync=multisplit"})
	if err != nil {
		t.Fatal(err)
	}
	e := sim.Engine{
		Host: sim.DefaultUserPCTopology(), Winws: wm,
		SingBox: &sim.SingBoxModel{Enabled: true, HasTUN: true, RouteFinal: "direct", DNSFinal: "dns-remote"},
	}
	tr := e.TraceFlow(f)
	if ok, reason := EvaluateVerdict(tr); !ok || len(tr.Warnings) != 1 || !strings.HasPrefix(tr.Warnings[0], "GEO_DNS_CDN_MISMATCH:") {
		t.Fatalf("explicit remote DNS should warn, got %+v %s", tr, reason)
	}
	e.SingBox.DNSFinal = "dns-direct"
	if ok, reason := EvaluateVerdict(e.TraceFlow(f)); ok || !strings.Contains(reason, "UNEXPECTED_DNS_SERVER") {
		t.Fatalf("stale DNS rule passed: %s", reason)
	}
	snap.State.Settings.DPI.BypassVPNForDPI = false
	checkDNS(check{"psynet.gg", rocketLeaguePath, "dns-remote", true})
	checkDNS(check{"www.youtube.com", chromePath, "dns-remote", false})
	snap.State.Settings.DPI.UseRemoteDNS = false
	checkDNS(check{"psynet.gg", rocketLeaguePath, "dns-direct", false})
}

func TestSharedProxyDoesNotOverrideBrowser(t *testing.T) {
	for _, tc := range []struct {
		appOnly  bool
		failures int
	}{{true, 0}, {false, 3}} {
		var snap myvpnaudit.Snapshot
		snap.State.Settings.PerApp.Mode = "whitelist"
		process := ""
		if tc.appOnly {
			process = `"process_name":["DeffronConnect.exe"],`
		}
		cfg := `{"inbounds":[{"type":"mixed","tag":"mixed-in"}],"dns":{"final":"dns-remote"},"route":{"final":"direct","rules":[{` + process + `"inbound":["mixed-in"],"port":[443],"domain":["ipwho.is","api.ipify.org","ident.me"],"outbound":"proxy-select"}]}}`
		m, err := sim.LoadSingBoxFromJSON([]byte(cfg), "")
		if err != nil {
			t.Fatal(err)
		}
		e := sim.Engine{Host: sim.DefaultUserPCTopology(), SingBox: m}
		failed, checked := 0, 0
		for _, f := range BuildAuditSuite(OptionsFromSnapshot(&snap), "DeffronConnect.exe") {
			if f.MixedInbound != "mixed-in" || f.ProcessPath != firefoxPath {
				continue
			}
			checked++
			if ok, _ := EvaluateVerdict(e.TraceFlow(f)); !ok {
				failed++
			}
		}
		if checked != 3 || failed != tc.failures {
			t.Fatalf("appOnly=%t checked=%d failed=%d", tc.appOnly, checked, failed)
		}
	}
}

func TestExplicitPolicyExpectations(t *testing.T) {
	var s myvpnaudit.Snapshot
	err := json.Unmarshal([]byte(`{"settings":{"per_app":{"mode":"whitelist","targets":[{"kind":"exe","value":"Discord.exe","enabled":true}]},"dpi":{"enabled":true,"bypass_vpn_for_dpi":true},"custom_rules":[{"enabled":true,"match":"domain_suffix","value":"discord.gg","outbound":"proxy"},{"enabled":true,"match":"domain","value":"gateway.discord.gg","outbound":"block"}]}}`), &s.State)
	if err != nil {
		t.Fatal(err)
	}
	s.DiscordInDPI = true
	checked := 0
	for _, f := range BuildUserHybridSuite(OptionsFromSnapshot(&s)) {
		switch f.Domain {
		case "gateway.discord.gg":
			checked++
			if f.ExpectPath != "reject" || f.ExpectDNS != "reject" {
				t.Fatal(f)
			}
		case "finland1024.discord.media":
			checked++
			if f.ExpectPath != "vpn" {
				t.Fatal(f)
			}
		}
	}
	if checked != 2 {
		t.Fatal("Discord test cases missing")
	}
}

func TestMixedNameHasNoDestinationIPYet(t *testing.T) {
	var snap myvpnaudit.Snapshot
	if err := json.Unmarshal([]byte(`{"settings":{"custom_rules":[
		{"enabled":true,"match":"ip_cidr","value":"192.0.2.0/24","outbound":"block"},
		{"enabled":true,"match":"domain","value":"web.test","outbound":"proxy"}
	]}}`), &snap.State); err != nil {
		t.Fatal(err)
	}
	o := OptionsFromSnapshot(&snap)
	f := sim.FlowRequest{MixedInbound: "mixed-in", Domain: "web.test", DestIPv4: "192.0.2.8"}
	if route, dns := o.customTargets(f); route != "vpn" || dns != "dns-remote" {
		t.Fatal(route, dns)
	}
	f.MixedInbound = ""
	if route, dns := o.customTargets(f); route != "reject" || dns != "dns-remote" {
		t.Fatal(route, dns)
	}
}
