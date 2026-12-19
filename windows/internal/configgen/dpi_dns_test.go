package configgen

import (
	"myvpn/internal/model"
	"reflect"
	"slices"
	"testing"
)

func TestDPIDNSChoicePreservesAppRoutes(t *testing.T) {
	s := model.DefaultSettings()
	s.DPI.Enabled = true
	s.DPI.EnableYouTube = true
	s.DPI.CustomDomains = []string{"custom.example.org"}
	s.PerApp.Mode = model.PerAppBlacklist
	s.PerApp.Targets = []model.AppTargetRule{{Enabled: true, Kind: "exe", Value: "game.exe"}}
	var direct, remote BuildContext
	applyLayer2DPICoordination(&direct, s)
	s.DPI.UseRemoteDNS = true
	applyLayer2DPICoordination(&remote, s)
	if !reflect.DeepEqual(direct.RouteRules, remote.RouteRules) {
		t.Fatal("DNS choice changed traffic routing")
	}
	for _, host := range []string{"psynet.gg", "discord.com", "youtube.com", "custom.example.org"} {
		for _, c := range []struct {
			rules  []DNSRule
			server string
		}{{direct.DNSRules, TagDNSDirect}, {remote.DNSRules, TagDNSRemote}} {
			if !slices.ContainsFunc(c.rules, func(r DNSRule) bool { return r.Server == c.server && slices.Contains(r.DomainSuffix, host) }) {
				t.Errorf("expected %s to use %s", host, c.server)
			}
		}
	}
	b, err := BuildJSON(BuildInput{Settings: s, Nodes: sampleNodes()})
	if err != nil {
		t.Fatal(err)
	}
	validateWithSingBoxBinary(t, b)
	s.DPI.BypassVPNForDPI = false
	var manual BuildContext
	applyLayer2DPICoordination(&manual, s)
	if len(manual.DNSRules) != 1 || manual.DNSRules[0].Server != TagDNSRemote || len(manual.RouteRules) > 0 {
		t.Fatalf("unexpected rules in manual mode: %+v", manual)
	}
	s.DPI.Enabled = false
	var off BuildContext
	applyLayer2DPICoordination(&off, s)
	if len(off.DNSRules) > 0 || len(off.RouteRules) > 0 {
		t.Fatal("DPI rules remain when disabled")
	}
}
