package configgen

import "myvpn/internal/model"

// ExitIPHosts returns the exact HTTPS services used by the dashboard.
func ExitIPHosts() []string {
	return []string{"ipwho.is", "api.ipify.org", "ident.me"}
}

// applyLayer0System добавляет защиту от петель маршрутизации, мгновенный отказ IPv6 до рукопожатия,
// сниффинг, перехват DNS и защиту от утечек.
func applyLayer0System(ctx *BuildContext, settings model.AppSettings) {
	// The dashboard uses an HTTP CONNECT request to our loopback proxy. It
	// must reach the selector before the client's own loop-prevention rule,
	// even if the default for other apps is direct. Never override TUN here.
	ctx.RouteRules = append(ctx.RouteRules, RouteRule{
		// Browsers can share mixed-in and must retain their own per-app route.
		ProcessName: []string{"myvpn.exe", "DeffronConnect.exe", "DeffronVPN.exe"},
		Inbound:     []string{"mixed-in"},
		Domain:      ExitIPHosts(),
		Port:        []uint16{443},
		Action:      "route",
		Outbound:    TagProxySelect,
	})

	loopProcesses := []string{
		"myvpn.exe",
		"DeffronConnect.exe",
		"DeffronVPN.exe",
		"myvpn-service.exe",
		"sing-box.exe",
		"winws.exe",
	}
	var loopRegex []string

	if settings.OpenVPN.Enabled {
		// Включая службу OpenVPN Connect v3 (ovpnagent.exe), классический OpenVPN и все утилиты в папке OpenVPN!
		loopProcesses = append(loopProcesses,
			"ovpnagent.exe",
			"OpenVPNConnect.exe",
			"openvpn.exe",
			"openvpnserv.exe",
			"openvpnserv2.exe",
			"ovpnconnector.exe",
			"openvpn-gui.exe",
			"AgentOvpn.exe",
		)
		loopRegex = append(loopRegex, `(?i).*\\OpenVPN.*\\.*\.exe$`)
	}
	appendProcessRules(ctx, RouteRule{Action: "route", Outbound: TagDirect}, loopProcesses, nil, loopRegex)

	// КРИТИЧНО (как в hiddify-core): TUN поднимает fdfe:dcba:9875::1/126 (::/0) для защиты от утечек IPv6.
	// Из-за этого браузеры включают IPv6 и стучатся на dual-stack сайты (mail.yandex.ru, yandex.ru -> 2a02:6b8::).
	// Если правило reject стоит ПОСЛЕ sniff (или отсутствует в prefer_ipv4), sing-tun принимает TCPv6-хендшейк
	// ради чтения SNI, браузер отменяет фоллбэк на IPv4, а затем direct падает на IPv4-only провайдере с ERR_CONNECTION_CLOSED!
	// Отказ ДО sniff мгновенно сбрасывает IPv6 SYN до рукопожатия, и браузер за 0 мс открывает сайт по IPv4.
	if settings.DomainStrategy != model.StrategyPreferIPv6 {
		if settings.BypassLAN {
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				IPVersion:   6,
				IPIsPrivate: true,
				Action:      "route",
				Outbound:    TagDirect,
			})
		}
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			IPVersion: 6,
			Action:    "reject",
		})
	}

	ctx.RouteRules = append(ctx.RouteRules, RouteRule{
		Action: "sniff",
	})

	ctx.RouteRules = append(ctx.RouteRules, RouteRule{
		Protocol: []string{"dns"},
		Action:   "hijack-dns",
	})
}
