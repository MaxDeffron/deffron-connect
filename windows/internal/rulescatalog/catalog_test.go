package rulescatalog

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestEffectiveListAndCatalogOverrides(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.DPI.Enabled = true
	settings.RuleOverrides = model.RuleOverrides{
		DisabledBuiltins: map[string][]string{
			GroupDPIDiscord:      {"discord.media"},
			GroupRuDirectDomains: {"vk.com"},
		},
		AddedItems: map[string][]string{
			GroupDPIDiscord:      {"custom-discord-edge.net"},
			GroupRuDirectDomains: {"gosuslugi.ru"},
		},
	}

	effDisc := EffectiveList(GroupDPIDiscord, BuiltinDPIDiscordDomains, settings.RuleOverrides)
	if slices.Contains(effDisc, "discord.media") {
		t.Fatal("отключённый встроенный домен discord.media не должен оставаться в EffectiveList")
	}
	if !slices.Contains(effDisc, "custom-discord-edge.net") {
		t.Fatal("добавленный пользовательский домен должен присутствовать в EffectiveList")
	}

	disDisc := DisabledBuiltinsList(GroupDPIDiscord, BuiltinDPIDiscordDomains, settings.RuleOverrides)
	if !slices.Contains(disDisc, "discord.media") {
		t.Fatalf("ожидался discord.media в DisabledBuiltinsList, получено %v", disDisc)
	}

	cat := BuildCatalog(settings, true)
	if len(cat) != 8 {
		t.Fatalf("ожидалось 8 групп в каталоге, получено %d", len(cat))
	}
	if cat[0].ModifiedCount != 2 {
		t.Fatalf("для группы Discord ожидалось ModifiedCount=2 (1 выкл + 1 добавлен), получено %d", cat[0].ModifiedCount)
	}
}
