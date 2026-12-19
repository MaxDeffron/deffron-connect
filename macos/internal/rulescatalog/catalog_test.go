package rulescatalog

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestBuildCatalogHasFourMacRoutingGroups(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.BlockForeignRuMirrors = true

	groups := BuildCatalog(settings)
	if len(groups) != 4 {
		t.Fatalf("ожидалось ровно 4 группы для macOS, получено %d", len(groups))
	}

	expectedIDs := []string{
		GroupRuDirectDomains,
		GroupRuDirectCIDRs,
		GroupAIRuBlock,
		GroupTechRuVPN,
	}
	for i, want := range expectedIDs {
		if groups[i].ID != want {
			t.Fatalf("группа[%d]: ожидался id %q, получено %q", i, want, groups[i].ID)
		}
		if groups[i].TotalCount == 0 || groups[i].ActiveCount != groups[i].TotalCount {
			t.Fatalf("группа %q: некорректные счётчики total=%d active=%d", want, groups[i].TotalCount, groups[i].ActiveCount)
		}
	}

	if groups[0].EffectiveRoute != "direct" || !groups[0].GroupEnabled {
		t.Fatalf("ожидался активный direct для ru_direct_domains, получено route=%q enabled=%v", groups[0].EffectiveRoute, groups[0].GroupEnabled)
	}
	if groups[2].EffectiveRoute != "block" || !groups[2].GroupEnabled {
		t.Fatalf("ожидался активный block для ai_ru_block, получено route=%q enabled=%v", groups[2].EffectiveRoute, groups[2].GroupEnabled)
	}
	if groups[3].EffectiveRoute != "vpn" || !groups[3].GroupEnabled {
		t.Fatalf("ожидался активный vpn для tech_ru_vpn, получено route=%q enabled=%v", groups[3].EffectiveRoute, groups[3].GroupEnabled)
	}
}

func TestEffectiveListRespectsOverrides(t *testing.T) {
	ov := model.RuleOverrides{
		DisabledBuiltins: map[string][]string{
			GroupRuDirectDomains: {"VK.COM", ".su"},
		},
		AddedItems: map[string][]string{
			GroupRuDirectDomains: {"custom-bank.ru", "yandex.ru", "invalid domain"},
		},
	}

	eff := EffectiveList(GroupRuDirectDomains, BuiltinRuDirectSuffixes, ov)
	if slices.Contains(eff, "vk.com") || slices.Contains(eff, ".su") {
		t.Fatalf("отключённые домены не должны попадать в EffectiveList")
	}
	if !slices.Contains(eff, "custom-bank.ru") {
		t.Fatalf("пользовательский домен custom-bank.ru не попал в EffectiveList")
	}
	if slices.Contains(eff, "invalid domain") {
		t.Fatalf("домен с пробелом не должен попадать в EffectiveList")
	}

	settings := model.DefaultSettings()
	settings.DirectRu = false
	settings.RuleOverrides = ov
	groups := BuildCatalog(settings)
	g := groups[0]
	if g.EffectiveRoute != "vpn" || g.GroupEnabled {
		t.Fatalf("при DirectRu=false группа должна идти в vpn и быть неактивной")
	}
	if g.ModifiedCount != 3 { // 2 отключённых встроенных + 1 уникальный добавленный (yandex.ru уже есть)
		t.Fatalf("ожидалось ModifiedCount=3, получено %d", g.ModifiedCount)
	}
}
