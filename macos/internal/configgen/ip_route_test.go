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
		if !slices.Equal(r.ProcessName, []string{"myvpn", "MyVPN"}) || r.Action != "route" || r.Outbound != TagProxySelect || !slices.Equal(r.Inbound, []string{"mixed-in"}) || !slices.Equal(r.Domain, []string{"ipwho.is", "api.ipify.org", "ident.me"}) || !slices.Equal(r.Port, []uint16{443}) || len(r.DomainSuffix) > 0 {
			t.Fatalf("unexpected dashboard route in %s: %+v", mode, r)
		}
		loop := cfg.Route.Rules[1]
		if loop.Outbound != TagDirect || len(loop.ProcessName) == 0 {
			t.Fatal("missing process loop protection")
		}
		if mode == model.PerAppWhitelist && cfg.Route.Final != TagDirect {
			t.Fatal("whitelist default changed")
		}
	}
}
