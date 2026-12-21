package sim_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-dpi-emulator/internal/sim"
)

func newModel(t *testing.T, rules string) *sim.SingBoxModel {
	t.Helper()
	cfg := fmt.Sprintf(`{
		"inbounds":[{"type":"tun","tag":"tun-in","address":["172.20.0.1/30","fdfe::1/126"],"route_exclude_address":"192.0.2.0/24"}],
		"dns":{"final":"dns-remote","rules":[
			{"domain_suffix":"example.org","process_name":"test.exe","server":"dns-remote"},
			{"domain_suffix":"example.org","process_name":"svchost.exe","server":"dns-direct"}
		]},
		"route":{"rules":[%s],"final":"proxy-select"}
	}`, rules)
	m, err := sim.LoadSingBoxFromJSON([]byte(cfg), "")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestProcessRuleGroups(t *testing.T) {
	const single = `{"process_name":["other.exe","test.exe"],"process_path":"C:\\apps\\test.exe","process_path_regex":"(?i)^C:\\\\games\\\\","outbound":"direct"}`
	const split = `{"process_path":"C:\\apps\\test.exe","outbound":"direct"},{"process_path_regex":"(?i)^C:\\\\games\\\\","outbound":"direct"}`
	f := sim.FlowRequest{ProcessName: "TEST.EXE", ProcessPath: "c:/APPS/test.exe"}
	if got, _, _ := newModel(t, single).EvaluateRoute(f, 4, "198.51.100.1"); got != "proxy-select" {
		t.Fatalf("process_path_regex was ignored: %s", got)
	}
	for _, p := range []string{f.ProcessPath, `C:\games\subfolder\test.exe`} {
		f.ProcessPath = p
		if got, _, _ := newModel(t, split).EvaluateRoute(f, 4, "198.51.100.1"); got != "direct" {
			t.Fatalf("separate rule for %q failed: %s", p, got)
		}
	}
	combined := `{"process_path_regex":"(?i)^C:\\\\games\\\\","process_name":["example.exe","test.exe"],"outbound":"direct"}`
	if got, _, _ := newModel(t, combined).EvaluateRoute(f, 4, "198.51.100.1"); got != "direct" {
		t.Fatalf("all process conditions matched: %s", got)
	}
}

func TestConditionsApplyBeforeSniffAndRoute(t *testing.T) {
	m := newModel(t, `
		{"protocol":"tls","action":"reject"},
		{"inbound":"mixed-in","action":"sniff"},
		{"domain_suffix":"example.org","action":"reject"},
		{"inbound":"tun-in","network":"tcp","port":443,"action":"sniff"},
		{"protocol":"tls","domain_suffix":"example.org","ip_cidr":["198.51.100.0/24"],"outbound":"direct"}`)
	f := sim.FlowRequest{ProcessName: "test.exe", Domain: "WWW.EXAMPLE.ORG.", Network: "tcp", DestPort: 443, L7Proto: "tls"}
	if dns, _, _ := m.ResolveDNS(f.Domain, false); dns != "dns-direct" {
		t.Fatalf("Windows DNS service was not used: %s", dns)
	}
	if out, rule, sniffed := m.EvaluateRoute(f, 4, "203.0.113.3"); out != "direct" || !sniffed || rule != "rule#4(direct)" {
		t.Fatalf("unexpected decision: %s %s %v", out, rule, sniffed)
	}
	f.Domain = "unrelated.example"
	if out, _, _ := m.EvaluateRoute(f, 4, "198.51.100.4"); out != "direct" {
		t.Fatalf("CIDR in destination group did not match: %s", out)
	}
	f.Network = "udp"
	if out, _, sniffed := m.EvaluateRoute(f, 4, "198.51.100.4"); out != "proxy-select" || sniffed {
		t.Fatalf("nonmatching sniff affected route: %s %v", out, sniffed)
	}
	if out, _, _ := m.EvaluateRoute(f, 4, "192.0.2.10"); out != "direct" {
		t.Fatalf("TUN exclusion ignored: %s", out)
	}
}

func TestMixedCONNECTRoutesByNameBeforeSniff(t *testing.T) {
	cfg := `{
		"inbounds":[{"type":"tun","tag":"tun-in","route_exclude_address":"192.0.2.0/24"},
		            {"type":"mixed","tag":"mixed-in"},{"type":"mixed","tag":"other"}],
		"dns":{"final":"dns-remote","rules":[{"domain":"ipwho.is","action":"reject"}]},
		"route":{"rules":[
			{"ip_version":4,"action":"reject"},
			{"ip_cidr":"192.0.2.0/24","action":"reject"},
			{"protocol":"tls","action":"reject"},
			{"inbound":"mixed-in","domain":"ipwho.is","port":443,"outbound":"proxy-select"}
		],"final":"direct"}
	}`
	m, err := sim.LoadSingBoxFromJSON([]byte(cfg), "")
	if err != nil {
		t.Fatal(err)
	}
	wm, err := sim.LoadWinwsFromArgs("sample", []string{"--wf-tcp=443", "--filter-tcp=443", "--dpi-desync=multisplit"})
	if err != nil {
		t.Fatal(err)
	}
	e := sim.Engine{Host: sim.DefaultUserPCTopology(), SingBox: m, Winws: wm}
	f := sim.FlowRequest{MixedInbound: "mixed-in", Network: "tcp", Domain: "IPWHO.IS.", DestIPv4: "192.0.2.1", DestPort: 443, L7Proto: "tls"}
	if out, rule, sniffed := m.EvaluateRoute(f, 4, f.DestIPv4); out != "proxy-select" || rule != "rule#3(proxy-select)" || sniffed {
		t.Fatalf("CONNECT should have only the domain and port before sniff: %s %s %v", out, rule, sniffed)
	}
	tr := e.TraceFlow(f)
	if !tr.DeliveredOK || tr.SingBoxOutbound != "proxy-select" || tr.DNSServerUsed != "" || tr.SelectedIPFamily != 0 ||
		tr.TunCapturedByDPI || tr.PhysicalMatchedDPI {
		t.Fatalf("unexpected DNS, TUN or DPI processing for CONNECT: %+v", tr)
	}

	f.DestPort = 8443
	if tr := e.TraceFlow(f); tr.SingBoxOutbound != "direct" || !tr.DeliveredOK {
		t.Fatalf("another port matched the IP check: %+v", tr)
	}
	f.DestPort = 443
	f.MixedInbound = "other"
	if tr := e.TraceFlow(f); tr.SingBoxOutbound != "direct" || !tr.PhysicalMatchedDPI || tr.TunCapturedByDPI {
		t.Fatalf("wrong inbound or egress interface: %+v", tr)
	}
	f.MixedInbound = "tun-in"
	if tr := e.TraceFlow(f); tr.DeliveredOK || len(tr.Issues) != 1 || !strings.HasPrefix(tr.Issues[0], "MIXED_INBOUND_REQUIRED:") {
		t.Fatalf("TUN was treated as a mixed proxy: %+v", tr)
	}
	f.MixedInbound = ""
	if tr := e.TraceFlow(f); tr.SingBoxRuleMatch != "dns-reject" {
		t.Fatalf("normal TUN lookup skipped Dnscache: %+v", tr)
	}
}

func TestProxyWorkDNSRequiresAnExplicitResolve(t *testing.T) {
	const resolve = `{"inbound":"mixed-in","domain_suffix":"work.test","action":"resolve"},`
	const work = `{"domain_suffix":"work.test","outbound":"direct-ovpn"}`
	for _, tc := range []struct {
		name, rules, domain, wantDNS, wantOut string
	}{
		{"normal", resolve + work, "portal.work.test", "dns-ovpn", "direct-ovpn"},
		{"missing resolve", work, "portal.work.test", "", "direct-ovpn"},
		{"blocked", resolve + work, "gone.work.test", "reject", "reject"},
		{"unrelated", resolve + work, "other.test", "", "proxy-select"},
		{"earlier route wins", `{"domain":"portal.work.test","outbound":"direct"},` + resolve + work, "portal.work.test", "", "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := `{
				"inbounds":[{"type":"mixed","tag":"mixed-in"}],
				"dns":{"final":"dns-direct","rules":[
					{"domain":"gone.work.test","action":"reject"},
					{"process_name":"svchost.exe","server":"system"},
					{"domain_suffix":"work.test","server":"dns-ovpn"}
				]},
				"route":{"rules":[` + tc.rules + `],"final":"proxy-select"}
			}`
			m, err := sim.LoadSingBoxFromJSON([]byte(cfg), "")
			if err != nil {
				t.Fatal(err)
			}
			e := sim.Engine{Host: sim.DefaultUserPCTopology(), SingBox: m}
			req := sim.FlowRequest{Domain: tc.domain, DestIPv4: "192.0.2.9", DestPort: 443, Network: "tcp", ProcessName: "browser.exe", MixedInbound: "mixed-in"}
			trace := e.TraceFlow(req)
			if trace.DNSServerUsed != tc.wantDNS || trace.SingBoxOutbound != tc.wantOut ||
				trace.DeliveredOK != (tc.wantOut != "reject") || len(trace.Issues) != 0 {
				t.Fatal(trace)
			}
			if tc.wantOut == "direct-ovpn" {
				req.ExpectDNS = "dns-ovpn"
				if got := e.TraceFlow(req); (len(got.Issues) != 0) != (tc.wantDNS == "") {
					t.Fatalf("missing work DNS must fail the audit: %+v", got)
				}
			}
		})
	}
}

func TestIPv6FallbackOnlyBeforeSniff(t *testing.T) {
	f := sim.FlowRequest{Network: "tcp", Domain: "example.org", DestIPv4: "198.51.100.3", DestIPv6: "2001:db8::3", DestPort: 443, L7Proto: "tls"}
	host := sim.DefaultUserPCTopology()
	for _, tt := range []struct {
		rules     string
		family    int
		delivered bool
	}{
		{`{"ip_version":6,"action":"reject"},{"action":"sniff"},{"domain":"example.org","outbound":"direct"}`, 4, true},
		{`{"action":"sniff"},{"ip_version":6,"action":"reject"}`, 6, false},
		{`{"action":"sniff"},{"domain":"example.org","outbound":"direct"}`, 6, false},
	} {
		e := sim.Engine{Host: host, SingBox: newModel(t, tt.rules)}
		got := e.TraceFlow(f)
		if got.SelectedIPFamily != tt.family || got.DeliveredOK != tt.delivered {
			t.Fatalf("unexpected fallback for %s: %+v", tt.rules, got)
		}
	}
}

func TestInvalidOrUnsupportedSingBoxRulesFailClosed(t *testing.T) {
	for _, rule := range []string{
		`{"action":"route"}`,
		`{"action":"resolve"}`,
		`{"inbound":"mixed-in","action":"resolve"}`,
		`{"inbound":"tun-in","domain_suffix":"work.test","action":"resolve"}`,
		`{"inbound":"mixed-in","domain_suffix":"work.test","action":"resolve","outbound":"direct"}`,
		`{"outbound":"direct","rule_set":"unknown"}`,
		`{"outbound":"direct","process_path_regex":"["}`,
	} {
		cfg := `{"dns":{"final":"dns-remote"},"route":{"rules":[` + rule + `],"final":"proxy-select"}}`
		if _, err := sim.LoadSingBoxFromJSON([]byte(cfg), ""); err == nil {
			t.Fatalf("accepted unsupported rule %q", rule)
		}
	}
}

func TestWinwsRejectsIncompleteArguments(t *testing.T) {
	for _, args := range []string{
		"", "--wf-tcp=443", "--wf-tcp=443 --filter-tcp=443",
		"--wf-tcp=443 --filter-tcp=444-443 --dpi-desync=fake",
		"--wf-tcp=443 --filter-tcp=443 --dpi-desync=unknown",
		"--wf-tcp=443 --filter-tcp=443 --dpi-desync=fake --new",
		"--wf-iface=11 --wf-iface=12 --wf-tcp=443 --filter-tcp=443 --dpi-desync=fake",
		"--wf-tcp=443 --filter-tcp=443 --unknown=yes --dpi-desync=fake",
	} {
		if _, err := sim.LoadWinwsFromArgs("sample", strings.Fields(args)); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
}

func TestEmptyHostlistAndIPv6LiteralsAreNotWildcards(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ option, body string }{
		{"--hostlist=", "# empty\n"},
		{"--ipset=", "2001:db8::1\n"},
	} {
		file := filepath.Join(dir, "list.txt")
		if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		m, err := sim.LoadWinwsFromArgs("sample", []string{"--wf-tcp=443", "--filter-tcp=443", tc.option + file, "--dpi-desync=fake"})
		if err != nil {
			t.Fatal(err)
		}
		if m.MatchDesyncProfile("tcp", "2001:db8::2", 443, "example.com", "tls") != nil {
			t.Fatalf("%s became a wildcard", tc.option)
		}
	}
}

func TestDirectOutboundStillEntersTUNUnlessExcluded(t *testing.T) {
	wm, err := sim.LoadWinwsFromArgs("sample", []string{"--wf-tcp=443", "--filter-tcp=443", "--dpi-desync=multisplit"})
	if err != nil {
		t.Fatal(err)
	}
	sb := newModel(t, `{"process_name":"test.exe","outbound":"direct"}`)
	e := sim.Engine{Host: sim.DefaultUserPCTopology(), SingBox: sb, Winws: wm}
	f := sim.FlowRequest{ProcessName: "test.exe", Network: "tcp", DestIPv4: "198.51.100.1", DestPort: 443}
	if tr := e.TraceFlow(f); !tr.TunCapturedByDPI || tr.DeliveredOK || tr.SingBoxOutbound != "direct" {
		t.Fatalf("direct route hid TUN collision: %+v", tr)
	}
	f.DestIPv4 = "192.0.2.1"
	if tr := e.TraceFlow(f); tr.TunCapturedByDPI || !tr.DeliveredOK {
		t.Fatalf("TUN exclusion ignored: %+v", tr)
	}
}
