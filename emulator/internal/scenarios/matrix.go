package scenarios

import (
	"fmt"
	"strings"

	"net-dpi-emulator/internal/myvpnaudit"
	"net-dpi-emulator/internal/sim"
)

// SuiteOptions настраивает ожидания матрицы сценариев под выбранный пользователем режим.
type SuiteOptions struct {
	state                    *myvpnaudit.SafeStateSubset
	discordInDPI, gamesInDPI bool
	YouTubeInDPI             bool
	DiscordDirectDPI         bool // если true — Discord идёт мимо VPN напрямую через DPI; иначе через VPN
	DirectRuEnabled          bool // если true — Яндекс / .ru идут напрямую без потерь на IPv6
	BlockRuAIMirrors         bool // если true — openai.ru / claude.ru блокируются (reject)
	RocketLeagueInApp        bool // Rocket League добавлена в список прямого обхода мимо VPN
	DeadlockInApp            bool // Deadlock добавлена в список прямого обхода мимо VPN
	FirefoxDirect            bool
}

// BuildAuditSuite дополняет трафик приложений проверками самого клиента.
// Их маршруты задаёт системный слой до пользовательских правил и исключений.
func BuildAuditSuite(opts SuiteOptions, client string) []sim.FlowRequest {
	flows := BuildUserHybridSuite(opts)
	app := sim.FlowRequest{
		ProcessName:   client,
		ProcessPath:   `C:\Program Files\` + strings.TrimSuffix(client, ".exe") + `\` + client,
		Network:       "tcp",
		DestPort:      443,
		L7Proto:       "tls",
		DestIPv4:      "203.0.113.41",
		ExpectZeroDPI: true,
		MixedInbound:  "mixed-in",
		ExpectPath:    "proxy-select",
	}
	for _, domain := range []string{"ipwho.is", "api.ipify.org", "ident.me"} {
		app.Name = client + " VPN IP (mixed-in) -> " + domain
		app.Domain = domain
		flows = append(flows, app)
	}

	// Исключение не распространяется на поддомены и обычный трафик TUN.
	app.ExpectPath = "direct"
	app.Name = client + " (mixed-in) -> sub.ipwho.is"
	app.Domain = "sub.ipwho.is"
	flows = append(flows, app)

	app.Name = client + " (TUN) -> ipwho.is"
	app.Domain = "ipwho.is"
	app.MixedInbound = ""
	app.PreResolved = true
	flows = append(flows, app)
	if opts.state != nil {
		// Browser requests share the listener but must not inherit dashboard routing.
		for _, host := range []string{"ipwho.is", "api.ipify.org", "ident.me"} {
			browser := sim.FlowRequest{Name: "Firefox (mixed-in) -> " + host, ProcessName: "firefox.exe", ProcessPath: firefoxPath, Domain: host, DestPort: 443, Network: "tcp", L7Proto: "tls", MixedInbound: "mixed-in", DestIPv4: "203.0.113.41"}
			opts.applyExpectations(&browser)
			browser.ExpectDNS = ""
			flows = append(flows, browser)
		}
		if opts.FirefoxDirect {
			// Force an already-resolved domain through the route rules too.
			cached := sim.FlowRequest{Name: "Firefox cached -> Discord", ProcessName: "firefox.exe", ProcessPath: firefoxPath, Domain: "discord.com", DestPort: 443, Network: "tcp", L7Proto: "tls", DestIPv4: "162.159.135.232", PreResolved: true}
			opts.applyExpectations(&cached)
			cached.ExpectDNS = ""
			flows = append(flows, cached)
		}
	}
	return flows
}

// CorporateFlows is used only with the synthetic OpenVPN snapshot.
func CorporateFlows() []sim.FlowRequest {
	return []sim.FlowRequest{
		{Name: "OpenVPN corporate address", Domain: "portal.corp.test", DestIPv4: "192.0.2.70", Network: "tcp", DestPort: 443, L7Proto: "tls", ExpectDNS: "dns-ovpn", ExpectPath: "direct-ovpn", ExpectZeroDPI: true},
		{Name: "OpenVPN short name", Domain: "intranet", DestIPv4: "192.0.2.71", Network: "tcp", DestPort: 443, L7Proto: "tls", ExpectDNS: "dns-ovpn", ExpectPath: "direct-ovpn", ExpectZeroDPI: true},
		{Name: "OpenVPN gateway", DestIPv4: "192.0.2.40", Network: "tcp", DestPort: 443, L7Proto: "tls", PreResolved: true, ExpectPath: "direct", ExpectZeroDPI: true},
		{Name: "Work DNS before regional .ru", Domain: "portal.int.example.ru", DestIPv4: "10.42.1.70", Network: "tcp", DestPort: 443, L7Proto: "tls", ExpectDNS: "dns-ovpn-3", ExpectPath: "os-openvpn", ExpectZeroDPI: true},
		{Name: "Work route with cached IP", DestIPv4: "10.42.1.70", PreResolved: true, Network: "tcp", DestPort: 443, L7Proto: "tls", ExpectPath: "os-openvpn", ExpectZeroDPI: true},
		{Name: "Unavailable work namespace", Domain: "portal.offline.example.ru", DestIPv4: "192.0.2.82", Network: "tcp", DestPort: 443, L7Proto: "tls", ExpectDNS: "reject", ExpectPath: "reject", ExpectZeroDPI: true},
		{Name: "Other regional .ru", Domain: "public.example.ru", DestIPv4: "192.0.2.83", Network: "tcp", DestPort: 443, L7Proto: "tls", ExpectDNS: "dns-ru", ExpectPath: "direct", ExpectZeroDPI: true},
		{Name: "CONNECT work suffix", MixedInbound: "mixed-in", Domain: "portal.corp.test", DestIPv4: "192.0.2.70", Network: "tcp", DestPort: 443, ExpectDNS: "dns-ovpn", ExpectPath: "direct-ovpn", ExpectZeroDPI: true},
		{Name: "CONNECT short name", MixedInbound: "mixed-in", Domain: "intranet", DestIPv4: "192.0.2.71", Network: "tcp", DestPort: 443, ExpectDNS: "dns-ovpn", ExpectPath: "direct-ovpn", ExpectZeroDPI: true},
		{Name: "CONNECT work policy before regional .ru", MixedInbound: "mixed-in", Domain: "portal.int.example.ru", DestIPv4: "10.42.1.70", Network: "tcp", DestPort: 443, ExpectDNS: "dns-ovpn-3", ExpectPath: "direct-ovpn", ExpectZeroDPI: true},
		{Name: "CONNECT unavailable work namespace", MixedInbound: "mixed-in", Domain: "portal.offline.example.ru", Network: "tcp", DestPort: 443, ExpectPath: "reject", ExpectZeroDPI: true},
	}
}

// BuildUserHybridSuite строит синтетические сетевые потоки для проверки правил:
// браузер в VPN (YouTube, ChatGPT, Google.ru, Яндекс Почта) + игры/браузер мимо VPN через прямой DPI (Rocket League, Deadlock, Discord, Firefox).
func BuildUserHybridSuite(opts SuiteOptions) []sim.FlowRequest {
	ytExpectPath := "vpn"
	ytZeroDPI := !opts.YouTubeInDPI
	if opts.YouTubeInDPI {
		ytExpectPath = "direct+dpi"
	}

	discordRoute := "vpn"
	if opts.DiscordDirectDPI {
		discordRoute = "direct+dpi"
	}

	yandexPath := "vpn"
	if opts.DirectRuEnabled {
		yandexPath = "direct"
	}

	aiMirrorPath := yandexPath
	if opts.DirectRuEnabled && opts.BlockRuAIMirrors {
		aiMirrorPath = "reject"
	}

	flows := []sim.FlowRequest{
		{
			Name:          "Chrome -> YouTube Video TLS",
			ProcessName:   "chrome.exe",
			ProcessPath:   chromePath,
			Network:       "tcp",
			Domain:        "video-test.googlevideo.com",
			DestIPv4:      "142.250.74.14",
			DestPort:      443,
			L7Proto:       "tls",
			ExpectPath:    ytExpectPath,
			ExpectZeroDPI: ytZeroDPI,
		},
		{
			Name:          "Chrome -> YouTube Web QUIC/UDP",
			ProcessName:   "chrome.exe",
			ProcessPath:   chromePath,
			Network:       "udp",
			Domain:        "www.youtube.com",
			DestIPv4:      "142.250.185.206",
			DestPort:      443,
			L7Proto:       "quic",
			ExpectPath:    ytExpectPath,
			ExpectZeroDPI: ytZeroDPI,
		},
		{
			Name:          "Chrome -> ChatGPT",
			ProcessName:   "chrome.exe",
			ProcessPath:   chromePath,
			Network:       "tcp",
			Domain:        "chatgpt.com",
			DestIPv4:      "172.64.155.209", // Cloudflare IP! Проверяет, не ломает ли WinDivert ipset-all пакеты внутри TUN!
			DestPort:      443,
			L7Proto:       "tls",
			ExpectPath:    "vpn",
			ExpectZeroDPI: true,
		},
		{
			Name:          "Chrome -> openai.ru",
			ProcessName:   "chrome.exe",
			ProcessPath:   chromePath,
			Network:       "tcp",
			Domain:        "openai.ru",
			DestIPv4:      "185.215.4.12",
			DestPort:      443,
			L7Proto:       "tls",
			ExpectPath:    aiMirrorPath,
			ExpectZeroDPI: true,
		},
		{
			Name:          "Chrome -> mail.yandex.ru (IPv4+IPv6)",
			ProcessName:   "chrome.exe",
			ProcessPath:   chromePath,
			Network:       "tcp",
			Domain:        "mail.yandex.ru",
			DestIPv4:      "77.88.21.37",
			DestIPv6:      "2a02:6b8:a::a",
			DestPort:      443,
			L7Proto:       "tls",
			ExpectPath:    yandexPath,
			ExpectZeroDPI: true,
		},
	}

	if opts.RocketLeagueInApp {
		flows = append(flows,
			sim.FlowRequest{
				Name:        "Rocket League -> PsyNet Matchmaking TLS",
				ProcessName: "RocketLeague.exe",
				ProcessPath: rocketLeaguePath,
				Network:     "tcp",
				Domain:      "psynet.gg",
				DestIPv4:    "104.18.10.20", // Cloudflare
				DestPort:    443,
				L7Proto:     "tls",
				ExpectPath:  "direct+dpi",
			},
			sim.FlowRequest{
				Name:        "Rocket League -> Матч игровой сервер UDP 7788",
				ProcessName: "RocketLeague.exe",
				ProcessPath: rocketLeaguePath,
				Network:     "udp",
				Domain:      "",
				DestIPv4:    "172.65.200.45", // Cloudflare Spectrum / AWS игровой узел из ipset-all
				DestPort:    7788,
				L7Proto:     "game_udp",
				ExpectPath:  "direct+dpi",
			},
		)
	}

	if opts.DeadlockInApp {
		flows = append(flows, sim.FlowRequest{
			Name:        "Deadlock (project8.exe) -> Valve Game Server UDP 27025",
			ProcessName: "project8.exe",
			ProcessPath: deadlockPath,
			Network:     "udp",
			Domain:      "",
			DestIPv4:    "155.133.248.34", // Чистый игровой сервер Valve вне списка блокировок РКН
			DestPort:    27025,
			L7Proto:     "valve_udp",
			ExpectPath:  "direct",
		})
	}

	if opts.FirefoxDirect {
		flows = append(flows, sim.FlowRequest{
			Name:        "Firefox -> Discord Web TLS",
			ProcessName: "firefox.exe",
			ProcessPath: firefoxPath,
			Network:     "tcp",
			Domain:      "discord.com",
			DestIPv4:    "162.159.135.232",
			DestPort:    443,
			L7Proto:     "tls",
			ExpectPath:  "direct+dpi",
		})
		if !opts.YouTubeInDPI {
			flows = append(flows, sim.FlowRequest{
				Name:          "Firefox -> YouTube при ВЫКЛ категории YouTube в DPI (проверка фильтра)",
				ProcessName:   "firefox.exe",
				ProcessPath:   firefoxPath,
				Network:       "tcp",
				Domain:        "www.youtube.com",
				DestIPv4:      "142.250.185.206",
				DestPort:      443,
				L7Proto:       "tls",
				ExpectPath:    expectedYouTubeBlock,
				ExpectZeroDPI: true,
			})
		}
	}

	flows = append(flows,
		sim.FlowRequest{
			Name:          "Discord Desktop -> Gateway TLS 443",
			ProcessName:   "Discord.exe",
			ProcessPath:   discordPath,
			Network:       "tcp",
			Domain:        "gateway.discord.gg",
			DestIPv4:      "162.159.133.234",
			DestPort:      443,
			L7Proto:       "tls",
			ExpectPath:    discordRoute,
			ExpectZeroDPI: discordRoute == "vpn",
		},
		sim.FlowRequest{
			Name:          "Discord Desktop -> Голосовой канал UDP 50005 (WebRTC / Discord Voice)",
			ProcessName:   "Discord.exe",
			ProcessPath:   discordPath,
			Network:       "udp",
			Domain:        "finland1024.discord.media",
			DestIPv4:      "66.22.241.80",
			DestPort:      50005,
			L7Proto:       "discord",
			ExpectPath:    discordRoute,
			ExpectZeroDPI: discordRoute == "vpn",
		},
	)

	if opts.state != nil {
		for i := range flows {
			opts.applyExpectations(&flows[i])
		}
	}
	return flows
}

// EvaluateVerdict проверяет соответствие трассы ожиданиям сценария и возвращает флаг успеха + причину ошибки.
func EvaluateVerdict(tr sim.FlowTrace) (passed bool, reason string) {
	if tr.Flow.ExpectPath == expectedYouTubeBlock {
		if tr.SingBoxOutbound == "direct" && !tr.DeliveredOK && !tr.PhysicalMatchedDPI && !tr.TunCapturedByDPI &&
			len(tr.Issues) == 1 && strings.HasPrefix(tr.Issues[0], "BLOCKED_BY_TSPU_NO_DPI:") {
			return true, "OK -> Direct без DPI, моделируемая блокировка YouTube ожидаема"
		}
		return false, "ожидалась только блокировка YouTube на прямом маршруте без DPI: " + strings.Join(tr.Issues, " | ")
	}
	if len(tr.Issues) > 0 {
		return false, strings.Join(tr.Issues, " | ")
	}
	if tr.TunCapturedByDPI || tr.Flow.ExpectZeroDPI && tr.PhysicalMatchedDPI {
		return false, "неожиданное вмешательство DPI"
	}
	switch tr.Flow.ExpectPath {
	case "vpn", "proxy-select":
		if !tr.DeliveredOK {
			return false, "поток в VPN оборвался"
		}
		if tr.Flow.ExpectPath == "proxy-select" && tr.SingBoxOutbound != "proxy-select" {
			return false, fmt.Sprintf("проверка IP должна использовать выбранный сервер proxy-select, получено %s (%s)", tr.SingBoxOutbound, tr.SingBoxRuleMatch)
		}
		if (tr.SingBoxOutbound != "proxy-select" && tr.SingBoxOutbound != "auto") || tr.PhysicalMatchedDPI {
			return false, fmt.Sprintf("ожидался выход через VPN, но выбран outbound=%s (%s)", tr.SingBoxOutbound, tr.SingBoxRuleMatch)
		}
		return true, fmt.Sprintf("OK -> VPN (%s), DPI не вмешивался", tr.SingBoxOutbound)

	case "os-openvpn":
		if !tr.DeliveredOK || !tr.ViaWorkRoute || tr.SingBoxRuleMatch != "route-exclude-address" {
			return false, "expected a Windows route through the corporate adapter"
		}
		return true, "OK -> Windows OpenVPN route"
	case "direct-ovpn":
		if !tr.DeliveredOK || tr.SingBoxOutbound != "direct-ovpn" {
			return false, "expected the corporate adapter"
		}
		return true, "OK -> OpenVPN"
	case "direct":
		if !tr.DeliveredOK || tr.SingBoxOutbound != "direct" || tr.ViaWorkRoute {
			return false, fmt.Sprintf("ожидался прямой выход direct, получено outbound=%s delivered=%v", tr.SingBoxOutbound, tr.DeliveredOK)
		}
		return true, fmt.Sprintf("OK -> Direct (физ. адаптер IfIdx=%d)", tr.EgressIfIdx)

	case "direct+dpi":
		if !tr.DeliveredOK || tr.SingBoxOutbound != "direct" || !tr.PhysicalMatchedDPI || tr.DPIProfileMatched <= 0 || tr.DPIDesyncMode == "" {
			return false, fmt.Sprintf("ожидался прямой обход direct+dpi, получено outbound=%s dpiMatched=%v delivered=%v",
				tr.SingBoxOutbound, tr.PhysicalMatchedDPI, tr.DeliveredOK)
		}
		return true, fmt.Sprintf("OK -> Direct + DPI профиль #%d (%s, DNS=%s, IfIdx=%d)",
			tr.DPIProfileMatched, tr.DPIDesyncMode, tr.DNSServerUsed, tr.EgressIfIdx)

	case "reject":
		if tr.SingBoxOutbound != "reject" || tr.DeliveredOK {
			return false, fmt.Sprintf("ожидалась блокировка reject, получено outbound=%s", tr.SingBoxOutbound)
		}
		return true, fmt.Sprintf("OK -> Заблокировано (%s)", tr.SingBoxRuleMatch)

	}
	return false, "неизвестный ожидаемый маршрут"
}
