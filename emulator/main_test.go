package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-dpi-emulator/internal/scenarios"
	"net-dpi-emulator/internal/sim"
)

func TestMatrixMissingFilesAreIncomplete(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	status := run([]string{"--json", "--matrix", dir}, &out, &errOut)
	var got report
	if json.Unmarshal(out.Bytes(), &got) != nil || status != 2 || got.Errors != 4 || len(got.Cases) != 4 || got.Passed != 0 || strings.Contains(out.String(), filepath.Base(dir)) || errOut.Len() != 0 {
		t.Fatalf("status %d, out %s, err %s", status, &out, &errOut)
	}
}

func TestSnapshotRequiresChecker(t *testing.T) {
	dir := t.TempDir()
	for k, v := range map[string]string{"app-state.json": `{"settings":{"mode":"tun","dpi":{"enabled":false}}}`, "active-config.json": `{"inbounds":[{"type":"tun"}]}`} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f := snapshot("test", dir)
	var out bytes.Buffer
	status := run([]string{"--json", "--myvpn", dir, "--config", f.config, "--state", f.state}, &out, &out)
	if status != 2 || !strings.Contains(out.String(), "CORE_UNAVAILABLE") {
		t.Fatalf("status %d, out %s", status, &out)
	}
}

func TestNoExternalDetailsInReport(t *testing.T) {
	tr := sim.FlowTrace{
		Flow:          sim.FlowRequest{Name: "built-in scenario", Domain: "sensitive.example", ProcessPath: "sensitive"},
		DNSServerUsed: "sensitive", SingBoxOutbound: "sensitive", SingBoxRuleMatch: "rule#2(sensitive)",
		Issues: []string{"TUN_DPI_COLLISION: sensitive"},
	}
	row := summarize(tr, false)
	raw, _ := json.Marshal(row)
	if strings.Contains(string(raw), "sensitive") || row.Rule != "rule#2" || row.Issues[0] != "TUN_DPI_COLLISION" {
		t.Fatal(string(raw))
	}
}

func TestAuditClient(t *testing.T) {
	dir := t.TempDir()
	if auditClient(dir) != "DeffronConnect.exe" {
		t.Fatal("default client changed")
	}
	for _, name := range []string{"myvpn.exe", "DeffronVPN.exe", "DeffronConnect.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if got := auditClient(dir); got != name {
			t.Fatalf("selected %s, want %s", got, name)
		}
	}
}

func TestIPCheckRegressionReport(t *testing.T) {
	for _, client := range []string{"DeffronVPN.exe", "DeffronConnect.exe", "myvpn.exe"} {
		t.Run(client, func(t *testing.T) { checkIPRoutes(t, client) })
	}
}

func checkIPRoutes(t *testing.T, client string) {
	loop := `{"process_name":["` + client + `"],"outbound":"direct"}`
	const probe = `{"inbound":["mixed-in"],"domain":["ipwho.is","api.ipify.org","ident.me"],"port":[443],"outbound":"proxy-select"}`
	for _, tc := range []struct {
		name, rules, issue string
		failures           int
	}{
		{"RC1", loop, "IP_CHECK_DIRECT", 3},
		{"v1.2.0", probe + "," + loop, "", 0},
		{"late exception", loop + "," + probe, "IP_CHECK_DIRECT", 3},
		{"subdomains included", strings.Replace(probe, "domain", "domain_suffix", 1) + "," + loop, "UNEXPECTED_ROUTE", 1},
		{"selector bypassed", strings.Replace(probe, "proxy-select", "auto", 1) + "," + loop, "UNEXPECTED_ROUTE", 3},
		{"missing loop protection", probe, "UNEXPECTED_ROUTE", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := `{
				"inbounds":[{"type":"tun","tag":"tun-in"},{"type":"mixed","tag":"mixed-in"}],
				"dns":{"final":"dns-remote"},
				"route":{"rules":[` + tc.rules + `,{"action":"sniff"}],"final":"proxy-select"}
			}`
			model, err := sim.LoadSingBoxFromJSON([]byte(cfg), "")
			if err != nil {
				t.Fatal(err)
			}
			engine := sim.Engine{Host: sim.DefaultUserPCTopology(), SingBox: model}
			var mixed, tun, failed int
			for _, f := range scenarios.BuildAuditSuite(scenarios.SuiteOptions{}, client) {
				if f.ProcessName != client {
					continue
				}
				tr := engine.TraceFlow(f)
				ok, _ := scenarios.EvaluateVerdict(tr)
				row := summarize(tr, ok)
				if row.DNS != "" || row.DPI {
					t.Fatalf("unexpected DNS or DPI: %+v", row)
				}
				switch {
				case f.MixedInbound == "mixed-in" && row.IP == 0:
					mixed++
				case f.MixedInbound == "" && row.IP == 4 && f.Domain == "ipwho.is" && row.Expected == "direct":
					tun++
				default:
					t.Fatalf("unexpected app flow: %+v", row)
				}
				if !row.Passed {
					failed++
					if len(row.Issues) != 1 || row.Issues[0] != tc.issue {
						t.Fatalf("wrong failure: %+v", row)
					}
				}
			}
			if mixed != 4 || tun != 1 || failed != tc.failures {
				t.Fatalf("mixed=%d tun=%d failed=%d, want 4, 1, %d", mixed, tun, failed, tc.failures)
			}
		})
	}
}
