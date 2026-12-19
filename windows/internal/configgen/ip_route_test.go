package configgen

import (
	"myvpn/internal/model"
	"slices"
	"testing"
)

func TestDashboardUsesSelectorOnlyForLocalHTTPSChecks(t *testing.T) {
	for _, mode := range []model.PerAppMode{model.PerAppGlobal, model.PerAppBlacklist, model.PerAppWhitelist} {
		s := model.DefaultSettings()
		s.PerApp.Mode = mode
		cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()})
		if err != nil {
			t.Fatal(err)
		}
		r := cfg.Route.Rules[0]
		if !slices.Equal(r.ProcessName, []string{"myvpn.exe", "DeffronConnect.exe", "DeffronVPN.exe"}) || r.Action != "route" || r.Outbound != TagProxySelect || !slices.Equal(r.Inbound, []string{"mixed-in"}) || !slices.Equal(r.Domain, []string{"ipwho.is", "api.ipify.org", "ident.me"}) || !slices.Equal(r.Port, []uint16{443}) || len(r.DomainSuffix) > 0 {
			t.Fatalf("unexpected dashboard route in %s: %+v", mode, r)
		}
		loop := cfg.Route.Rules[1]
		for _, process := range []string{"myvpn.exe", "DeffronConnect.exe", "DeffronVPN.exe"} {
			if loop.Outbound != TagDirect || !slices.Contains(loop.ProcessName, process) {
				t.Fatalf("missing process loop protection for %s in %s", process, mode)
			}
		}
		if mode == model.PerAppWhitelist && cfg.Route.Final != TagDirect {
			t.Fatal("whitelist default changed")
		}
	}
}
