package rulescatalog

import (
	"strings"

	"myvpn/internal/model"
)

const (
	GroupDPIDiscord      = "dpi_discord"
	GroupDPIGames        = "dpi_games"
	GroupDPIYouTube      = "dpi_youtube"
	GroupDPIWeb          = "dpi_web"
	GroupRuDirectDomains = "ru_direct_domains"
	GroupRuDirectCIDRs   = "ru_direct_cidrs"
	GroupAIRuBlock       = "ai_ru_block"
	GroupTechRuVPN       = "tech_ru_vpn"
)

var BuiltinDPIDiscordProcesses = []string{
	"Discord.exe",
	"DiscordPTB.exe",
	"DiscordCanary.exe",
}

var BuiltinDPIDiscordDomains = []string{
	"discord.com",
	"discord.gg",
	"discordapp.com",
	"discordapp.net",
	"discord.media",
	"discordcdn.com",
	"dis.gd",
	"discord.app",
	"discord.co",
	"discord.design",
	"discord.dev",
	"discord.gift",
	"discord.gifts",
	"discord.new",
	"discord.store",
	"discord.status",
	"discord-activities.com",
	"discordactivities.com",
	"discordmerch.com",
	"discordpartygames.com",
	"discordsays.com",
	"discordsez.com",
	"discordstatus.com",
	"discord-attachments-uploads-prd.storage.googleapis.com",
	"stable.dl2.discordapp.net",
}

var BuiltinDPIGamingDomains = []string{
	"psynet.gg",
	"rocketleague.com",
	"epicgames.com",
	"epicgames.dev",
	"akamaized.net",
}

var BuiltinDPIYouTubeDomains = []string{
	"youtube.com",
	"googlevideo.com",
	"youtu.be",
	"ytimg.com",
	"ytimg.l.google.com",
	"yt3.ggpht.com",
	"yt4.ggpht.com",
	"yt3.googleusercontent.com",
	"jnn-pa.googleapis.com",
	"wide-youtube.l.google.com",
	"youtube-nocookie.com",
	"youtube-ui.l.google.com",
	"youtubeembeddedplayer.googleapis.com",
	"youtubekids.com",
	"youtube.googleapis.com",
	"youtubei.googleapis.com",
	"yt-video-upload.l.google.com",
}

var BuiltinDPIWebGeneralDomains = []string{
	"^dns.google",
	"^dns.quad9.net",
	"^dns.nextdns.io",
	"^doh.opendns.com",
	"^doh.cleanbrowsing.org",
	"^freedns.controld.com",
	"^wikimedia-dns.org",
	"^cloudflare-dns.com",
	"cloudflare-ech.com",
	"encryptedsni.com",
	"cloudflareaccess.com",
	"cloudflareapps.com",
	"cloudflarebolt.com",
	"cloudflareclient.com",
	"cloudflareinsights.com",
	"cloudflareok.com",
	"cloudflarepartners.com",
	"cloudflareportal.com",
	"cloudflarepreview.com",
	"cloudflareresolve.com",
	"cloudflaressl.com",
	"cloudflarestatus.com",
	"cloudflarestorage.com",
	"cloudflarestream.com",
	"cloudflaretest.com",
	"cloudfront.net",
	"zendesk.com",
	"frankerfacez.com",
	"ffzap.com",
	"betterttv.net",
	"7tv.app",
	"7tv.io",
	"localizeapi.com",
	"klipy.com",
	"live-video.net",
}

var BuiltinRuDirectSuffixes = []string{
	".ru",
	".su",
	".xn--p1ai",
	".xn--p1acf",
	".xn--80adxhks",
	".moscow",
	".tatar",
	"yandex.ru",
	"mail.yandex.ru",
	"ya.ru",
	"kinopoisk.ru",
	"dzen.ru",
	"dzeninfra.ru",
	"yandex.net",
	"yandex.com",
	"yandex.by",
	"yandex.kz",
	"yandex.uz",
	"yandex.md",
	"yandex.com.tr",
	"yandex.com.am",
	"yandex.com.ge",
	"yandex.co.il",
	"yandex.eu",
	"yandex.st",
	"yandex.sx",
	"yandex.org",
	"yango.com",
	"yastatic.net",
	"naydex.net",
	"yandexcloud.net",
	"yandexadexchange.net",
	"ya.cc",
	"ymetrica1.com",
	"webvisor.com",
	"webvisor.org",
	"turbopages.org",
	"edadeal.io",
	"vk.com",
	"vk.me",
	"vk-cdn.net",
	"vk-portal.net",
	"vkuser.net",
	"vkuseraudio.net",
	"vkuservideo.net",
	"vkuserlive.com",
	"userapi.com",
	"mvk.com",
	"mycdn.me",
	"mradx.net",
	"ozonusercontent.com",
	"wbstatic.net",
	"2gis.com",
	"gismeteo.st",
	"ngenix.net",
}

var BuiltinRuDirectCIDRs = []string{
	"5.45.192.0/18",
	"5.255.192.0/18",
	"37.9.64.0/18",
	"37.140.128.0/18",
	"51.250.0.0/17",
	"77.88.0.0/18",
	"84.201.128.0/18",
	"87.250.224.0/19",
	"93.158.128.0/18",
	"95.108.128.0/17",
	"130.193.32.0/19",
	"141.8.128.0/18",
	"158.160.0.0/16",
	"178.154.128.0/17",
	"185.32.187.0/24",
	"213.180.192.0/19",
	"2a02:6b8::/29",
}

var BuiltinForeignAISquatterRu = []string{
	"openai.ru",
	"chatgpt.ru",
	"codex.ru",
	"gemini.ru",
	"claude.ru",
	"anthropic.ru",
	"cursor.ru",
	"windsurf.ru",
	"codeium.ru",
	"githubcopilot.ru",
	"perplexity.ru",
	"midjourney.ru",
	"grok.ru",
	"xai.ru",
}

var BuiltinForeignTechRuVPN = []string{
	"google.ru",
	"youtube.ru",
	"googleusercontent.ru",
}

func normKey(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// EffectiveList возвращает активный список элементов группы = (встроенные минус отключённые чекбоксом) + пользовательские.
func EffectiveList(groupID string, builtins []string, ov model.RuleOverrides, extraUser ...string) []string {
	disabled := map[string]bool{}
	for _, d := range ov.DisabledBuiltins[groupID] {
		if k := normKey(d); k != "" {
			disabled[k] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, b := range builtins {
		k := normKey(b)
		if k == "" || disabled[k] || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, strings.TrimSpace(b))
	}
	for _, list := range [][]string{ov.AddedItems[groupID], extraUser} {
		for _, u := range list {
			clean := strings.TrimSpace(u)
			k := normKey(clean)
			if k == "" || strings.ContainsAny(clean, " \t/\\") && !strings.Contains(clean, "/") || disabled[k] || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, clean)
		}
	}
	return out
}

// DisabledBuiltinsList возвращает список явно отключённых пользователем встроенных элементов группы (например для исключения из DPI).
func DisabledBuiltinsList(groupID string, builtins []string, ov model.RuleOverrides) []string {
	disabled := map[string]bool{}
	for _, d := range ov.DisabledBuiltins[groupID] {
		if k := normKey(d); k != "" {
			disabled[k] = true
		}
	}
	var out []string
	for _, b := range builtins {
		if disabled[normKey(b)] {
			out = append(out, strings.TrimPrefix(strings.TrimSpace(b), "^"))
		}
	}
	return out
}

// BuildCatalog формирует полный прозрачный каталог всех 8 групп правил с их живыми эффективными маршрутами.
func BuildCatalog(settings model.AppSettings, dpiRunning bool) []model.RuleCatalogGroup {
	dpiActive := dpiRunning || settings.DPI.Enabled
	bypassDPI := settings.DPI.BypassVPNForDPI

	dpiRoute := func(catOn bool, bypassApplies bool) (string, string) {
		if !catOn {
			return "vpn", "Исключено из DPI · Через VPN"
		}
		if !dpiActive {
			return "vpn", "Готово для DPI (сейчас DPI выкл · Через VPN)"
		}
		if bypassApplies && bypassDPI {
			return "direct_dpi", "Прямой выход мимо VPN + Обход DPI"
		}
		return "direct_dpi", "Обход DPI на физ. карте (для прямых программ)"
	}

	rDisc, lDisc := dpiRoute(settings.DPI.EnableDiscord, true)
	rGame, lGame := dpiRoute(settings.DPI.EnableGames && settings.DPI.GameFilter != "off", false)
	if settings.DPI.EnableGames && settings.DPI.GameFilter != "off" && dpiActive {
		lGame = "DNS напрямую + Обход DPI для игр из списка «Мимо VPN»"
		if settings.DPI.UseRemoteDNS {
			lGame = "Удалённый DNS + DPI для исключений VPN"
		}
	}
	rYT, lYT := dpiRoute(settings.DPI.EnableYouTube, true)
	rWeb, lWeb := dpiRoute(settings.DPI.EnableWeb, false)
	if len(settings.DPI.CustomDomains) > 0 && dpiActive && bypassDPI && settings.DPI.EnableWeb {
		lWeb = "Cloudflare DPI + Свои домены напрямую мимо VPN"
	}

	ruRoute, ruLabel := "vpn", "Выключено · Идёт в туннель VPN"
	if settings.DirectRu {
		ruRoute, ruLabel = "direct", "Напрямую мимо VPN (с российским IP + DNS 77.88.8.8)"
	}

	aiRoute, aiLabel := "inactive", "Выключено (зависит от тумблера .ru + Защиты ИИ)"
	techRoute, techLabel := "vpn", "В туннель VPN (по общему маршруту)"
	if settings.DirectRu && settings.BlockForeignRuMirrors {
		aiRoute, aiLabel = "block", "Блокировка (Reject DNS и соединений)"
		techRoute, techLabel = "vpn", "Принудительно в VPN (скрывает РФ IP от Google)"
	}

	return []model.RuleCatalogGroup{
		makeGroup(
			GroupDPIDiscord,
			"DPI: Discord (чат, голос и медиа)",
			"Все домены шлюзов, CDN и голосовых каналов Discord. Отключённые пункты исключаются из winws и остаются в VPN.",
			"dpi", rDisc, lDisc,
			settings.DPI.EnableDiscord, "dpi.enable_discord", "domain",
			[]string{"Процессы: Discord.exe, DiscordPTB.exe, DiscordCanary.exe", "Голосовые порты UDP: 19294–19344, 50000–50100 (L7 discord/stun)"},
			BuiltinDPIDiscordDomains, settings.RuleOverrides, nil,
		),
		makeGroup(
			GroupDPIGames,
			"DPI: Игры и матчмейкинг (Rocket League / Epic)",
			"Домены авторизации и матчмейкинга игр. Работают в паре с игровым фильтром портов 1024–65535 и списком игр «Мимо VPN».",
			"dpi", rGame, lGame,
			settings.DPI.EnableGames && settings.DPI.GameFilter != "off", "dpi.enable_games", "domain",
			[]string{"Игровые порты GameFilter: 1024–65535 (" + strings.ToUpper(settings.DPI.GameFilter) + ")"},
			BuiltinDPIGamingDomains, settings.RuleOverrides, nil,
		),
		makeGroup(
			GroupDPIYouTube,
			"DPI: YouTube и Google Video",
			"Когда выключено (рекомендуется при активном VPN) — все 17 доменов жёстко исключены из DPI и работают через VPN без конфликтов.",
			"dpi", rYT, lYT,
			settings.DPI.EnableYouTube, "dpi.enable_youtube", "domain",
			nil,
			BuiltinDPIYouTubeDomains, settings.RuleOverrides, nil,
		),
		makeGroup(
			GroupDPIWeb,
			"DPI: Сайты, Cloudflare, стриминг и свои домены",
			"Встроенный список list-general.txt (Cloudflare ECH, 7TV/BTTV, Twitch video) плюс ваши дополнительные домены DPI.",
			"dpi", rWeb, lWeb,
			settings.DPI.EnableWeb, "dpi.enable_web", "domain",
			nil,
			BuiltinDPIWebGeneralDomains, settings.RuleOverrides, settings.DPI.CustomDomains,
		),
		makeGroup(
			GroupRuDirectDomains,
			"Напрямую: Домены .ru / .рф / Яндекс / VK",
			"Национальные зоны (.ru, .рф, .su) и не-.ru домены экосистемы Яндекса, Почты, Кинопоиска, VK и маркетплейсов.",
			"direct", ruRoute, ruLabel,
			settings.DirectRu, "direct_ru", "domain",
			[]string{"Отдельный российский резолвер: 77.88.8.8 (строго IPv4 без зависаний AAAA)", ".xn--p1ai = .рф · .xn--p1acf = .рус · .xn--80adxhks = .москва"},
			BuiltinRuDirectSuffixes, settings.RuleOverrides, nil,
		),
		makeGroup(
			GroupRuDirectCIDRs,
			"Напрямую: Подсети РФ (Яндекс AS13238 и Cloud)",
			"Прямой маршрут по IP-подсетям для QUIC/HTTP3 и прямых сокетов стриминга Яндекса без ожидания SNI.",
			"direct", ruRoute, ruLabel,
			settings.DirectRu, "direct_ru", "cidr",
			nil,
			BuiltinRuDirectCIDRs, settings.RuleOverrides, nil,
		),
		makeGroup(
			GroupAIRuBlock,
			"Блокировка: Защита зарубежных ИИ от .ru-зеркал",
			"Не даёт браузерам и IDE получать ответы от неофициальных .ru-зеркал и гео-пингов при включённом прямом .ru.",
			"block", aiRoute, aiLabel,
			settings.DirectRu && settings.BlockForeignRuMirrors, "block_foreign_ru_mirrors", "domain",
			nil,
			BuiltinForeignAISquatterRu, settings.RuleOverrides, nil,
		),
		makeGroup(
			GroupTechRuVPN,
			"Принудительно в VPN: Региональные домены Google",
			"Уводит google.ru и youtube.ru в VPN даже при включённом прямом .ru, чтобы сервисы Google/Gemini не определяли регион РФ.",
			"vpn", techRoute, techLabel,
			settings.DirectRu && settings.BlockForeignRuMirrors, "block_foreign_ru_mirrors", "domain",
			nil,
			BuiltinForeignTechRuVPN, settings.RuleOverrides, nil,
		),
	}
}

func makeGroup(
	id, title, desc, layer, effRoute, routeLabel string,
	groupEnabled bool, toggleSetting, itemKind string,
	notes []string, builtins []string, ov model.RuleOverrides, legacyAdded []string,
) model.RuleCatalogGroup {
	disabled := map[string]bool{}
	for _, d := range ov.DisabledBuiltins[id] {
		if k := normKey(d); k != "" {
			disabled[k] = true
		}
	}

	seen := map[string]bool{}
	var items []model.RuleCatalogItem
	activeCount := 0
	modifiedCount := 0

	for _, b := range builtins {
		clean := strings.TrimSpace(b)
		k := normKey(clean)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		isOff := disabled[k]
		if isOff {
			modifiedCount++
		} else {
			activeCount++
		}
		items = append(items, model.RuleCatalogItem{
			Value:   clean,
			Builtin: true,
			Enabled: !isOff,
			Kind:    itemKind,
			Note:    punycodeNote(clean),
		})
	}

	for _, list := range [][]string{ov.AddedItems[id], legacyAdded} {
		for _, u := range list {
			clean := strings.TrimSpace(u)
			k := normKey(clean)
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			modifiedCount++
			activeCount++
			items = append(items, model.RuleCatalogItem{
				Value:   clean,
				Builtin: false,
				Enabled: true,
				Kind:    itemKind,
			})
		}
	}

	return model.RuleCatalogGroup{
		ID:             id,
		Title:          title,
		Description:    desc,
		Layer:          layer,
		EffectiveRoute: effRoute,
		RouteLabel:     routeLabel,
		GroupEnabled:   groupEnabled,
		ToggleSetting:  toggleSetting,
		ItemKind:       itemKind,
		ExtraNotes:     notes,
		TotalCount:     len(items),
		ActiveCount:    activeCount,
		ModifiedCount:  modifiedCount,
		Items:          items,
	}
}

func punycodeNote(val string) string {
	switch strings.ToLower(val) {
	case ".xn--p1ai":
		return ".рф"
	case ".xn--p1acf":
		return ".рус"
	case ".xn--80adxhks":
		return ".москва"
	default:
		if strings.HasPrefix(val, "^") {
			return "точное совпадение"
		}
		return ""
	}
}
