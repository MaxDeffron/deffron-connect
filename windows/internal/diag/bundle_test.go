package diag

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

func TestBundleOmitsPrivateSettingsRoutesAndLogText(t *testing.T) {
	s := model.DefaultSettings()
	s.TunName = "private-tunnel"
	s.RemoteDNS = "https://private-resolver.example/dns-query/private-token"
	s.DirectDNS = "192.168.31.2"
	s.LatencyTestURL = "https://private-probe.example/generate_204?token=private-token"
	s.OpenVPN = model.OpenVPNSettings{
		Enabled: true, GatewayHost: "private-gateway.example", AdapterName: "private-adapter",
		CustomDomains: []string{"private.corp"}, CustomCIDRs: []string{"10.51.0.0/16"},
	}
	s.PerApp.Mode = model.PerAppWhitelist
	s.PerApp.Targets = []model.AppTargetRule{{Enabled: true, Name: "private-app", Kind: "folder", Value: "/Users/private-user/app"}}
	s.PerApp.Presets = []model.PerAppPreset{{Name: "private-preset"}}
	s.CustomRules = []model.CustomRule{{Enabled: true, Match: "domain", Value: "private-app.example", Outbound: "direct"}}
	s.RuleOverrides.AddedItems = map[string][]string{"private-group": {"private-site.example"}}
	s.DPI.CustomDomains = []string{"private-dpi.example"}
	s.DPI.Preset = "private-preset"
	s.Failover.Priority = map[string][]string{"private-profile": {"private-backup"}}

	cfg, err := configgen.BuildJSON(configgen.BuildInput{
		Settings: s, SelectedNodeTag: "private-tag", CacheFilePath: `C:\Users\private-user\cache.db`,
		Nodes: []model.Node{{
			Tag: "private-tag", Protocol: model.ProtoVLESS, Server: "dns-private-node.example", Port: 8443,
			Transport: model.TransportConfig{Type: "ws", Path: "/private-path", Headers: map[string]string{"private-header": "private-value"}},
		}},
		OpenVPNState: &configgen.OpenVPNRuntimeState{
			AdapterUp: true, InterfaceName: "private-interface", GatewayIPs: []string{"203.0.113.95"},
			DNSServers: []string{"192.168.31.2"}, DNSSuffixes: []string{"private.corp"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := BundleInput{
		Status: model.RuntimeStatus{
			KillSwitchActive: true, Failover: model.FailoverStatus{State: "waiting", From: "private-source", To: "private-target"},
			State: model.StateError, Mode: model.ModeTUN, SingBoxVersion: "sing-box version 1.14.4",
			LastError:         "lookup private-gateway.example on [2001:db8::7]:53: no such host",
			SelfHealTriggered: "private-path", SelectedNodeTag: "private-tag",
			OpenVPN: model.OpenVPNLiveInfo{AdapterUp: true, RoutesCount: 7, InterfaceName: "private-interface",
				Driver: "tap", DNSCount: 2, DomainsCount: 4, GuardState: "ready", GuardRoutes: 5, GuardDNS: 2},
		},
		Settings: s, ConfigJSON: cfg,
		Adapters: []netguard.AdapterSummary{{Name: "private-adapter", MTU: 1432, Up: true, Addresses: []string{"192.168.31.2/24", "fe80::f0/64"}}},
		RecentLogs: []model.LogEntry{
			{Time: "01:02:03", Level: "error", Source: "core", Message: "dial tcp [2001:db8::7]:443: i/o timeout\nAuthorization: Bearer private-token"},
			{Time: "private-time", Level: "private-level", Source: "private-source", Message: "GET https://private-user:private-password@private-app.example/private-token"},
		},
	}
	before, _ := json.Marshal(in)
	bundle := BuildSafeDebugBundle(in)
	after, _ := json.Marshal(in)
	if string(before) != string(after) {
		t.Fatal("the reporting path changed live settings, adapters or logs")
	}
	for _, leak := range []string{"private-", "private.corp", "10.51.0.0", "203.0.113.95", "192.168.31.2", "fe80::f0", "2001:db8::7", "Authorization"} {
		if strings.Contains(bundle, leak) {
			t.Errorf("sensitive value in bundle: %q", leak)
		}
	}
	for _, useful := range []string{"sing-box version 1.14.4", "whitelist", "armed=true | **Failover** waiting\n", "driver=tap, routes=7, dns_servers=2, zones=4", "state=ready, allowed_routes=5, allowed_dns=2", "1432", "vless", "8443", "dns-ovpn", "ws", "no such host", "[01:02:03] [core/error]", "timeout"} {
		if !strings.Contains(bundle, useful) {
			t.Errorf("missing diagnostic clue: %q", useful)
		}
	}
}

func TestSanitizerOmitsDynamicKeysAndUnknownConfigData(t *testing.T) {
	raw := []byte(`{
		"endpoints": [{"type":"wireguard","address":["2001:db8::4/128"],"peers":[{"port":51820,"address":"private-ip","reserved":[12,34,56],"private-field":"private-key"}]}],
		"outbounds": [{"type":"trojan","server":"dns-private.example","tls":{"enabled":true},"transport":{"type":"grpc","service_name":"private-name"},"plugin_opts":"private-token"}],
		"dns":{"servers":[{"server":"dns-private.example","type":"https","path":"/private-resolver"}]},
		"route":{"rules":[{"process_name":["private-app"],"ip_cidr":["203.0.113.95/32"],"action":"route","outbound":"direct"}]},
		"private-key":{"headers":{"private-header":"private-data"}}
	}`)
	out := SanitizeSingConfigJSON(raw)
	if !json.Valid([]byte(out)) {
		t.Fatal("sanitized report should be valid JSON")
	}
	for _, leak := range []string{"private-", "2001:db8::4", "203.0.113.95", "56"} {
		if strings.Contains(out, leak) {
			t.Errorf("config leaked %q", leak)
		}
	}
	for _, keep := range []string{"wireguard", "51820", "trojan", "grpc", "https", "direct", RedactedPlaceholder} {
		if !strings.Contains(out, keep) {
			t.Errorf("report lost %q", keep)
		}
	}
	for _, bad := range []string{`"private-data"`, `["private-data"]`, `{"private-data":`} {
		if got := SanitizeSingConfigJSON([]byte(bad)); !json.Valid([]byte(got)) || strings.Contains(got, "private-data") {
			t.Errorf("malformed config exposed: %q", got)
		}
	}
}

func TestBundleReportsGenerationFailureAndBoundsLogHistory(t *testing.T) {
	in := BundleInput{
		Status:    model.RuntimeStatus{SingBoxVersion: "private-version", State: "private-state", Mode: "private-mode"},
		ConfigErr: errors.New("неподдерживаемый протокол ноды: private-protocol"),
	}
	for i := range 43 {
		in.RecentLogs = append(in.RecentLogs, model.LogEntry{
			Time: fmt.Sprintf("12:00:%02d", i), Source: "client", Level: "warn",
			Message: "private-profile: address already in use",
		})
	}
	got := BuildSafeDebugBundle(in)
	if strings.Contains(got, "private-") || strings.Contains(got, "[12:00:02]") {
		t.Fatal("the report leaked metadata, config error, or older events")
	}
	if !strings.Contains(got, "неподдерживаемый протокол") || strings.Count(got, "address already in use") != 40 {
		t.Fatal("the report lost a config failure or failed to bound the event history")
	}
}

func TestBundleShowsKnownGenerationErrorsWithoutPrivateContext(t *testing.T) {
	for _, cause := range []error{configgen.ErrPortConflict, configgen.ErrInvalidDNS} {
		report := BuildSafeDebugBundle(BundleInput{ConfigErr: fmt.Errorf("private-gateway.example: %w", cause)})
		if strings.Contains(report, "private-") || !strings.Contains(report, cause.Error()) {
			t.Errorf("wrong error summary for %v", cause)
		}
	}
}

func TestConfigSummaryKeepsSelectedNodeBeyondSample(t *testing.T) {
	var nodes []model.Node
	for i := range 120 {
		nodes = append(nodes, model.Node{Tag: fmt.Sprintf("private-tag-%d", i), Protocol: model.ProtoVLESS, Server: "private-host.example", Port: 443})
	}
	nodes[len(nodes)-1].Protocol = model.ProtoTrojan
	cfg, err := configgen.BuildJSON(configgen.BuildInput{
		Settings: model.DefaultSettings(), Nodes: nodes, SelectedNodeTag: nodes[len(nodes)-1].Tag,
	})
	if err != nil {
		t.Fatal(err)
	}
	report := SanitizeSingConfigJSON(cfg)
	if strings.Contains(report, "private-") {
		t.Fatal("node identifiers were not removed")
	}
	var result struct {
		Outbounds []json.RawMessage `json:"outbounds"`
		Count     int               `json:"outbounds_count"`
		Selected  struct {
			Type string `json:"type"`
		} `json:"selected_node"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Outbounds) != maxConfigItems || result.Count != len(nodes)+3 || result.Selected.Type != "trojan" {
		t.Fatalf("sample size %d, total %d, selected type %q", len(result.Outbounds), result.Count, result.Selected.Type)
	}
}
