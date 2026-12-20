package configgen

import "myvpn/internal/model"

// ExitIPHosts returns the exact HTTPS services used by the dashboard.
func ExitIPHosts() []string {
	return []string{"ipwho.is", "api.ipify.org", "ident.me"}
}

// applyLayer0System добавляет защиту от петель маршрутизации на macOS, мгновенный отказ IPv6 до рукопожатия,
// сниффинг и перехват DNS.
// ВАЖНО: блокировка WebRTC STUN намеренно вынесена ниже Layer 3 (.ru / Яндекс.Телемост) и прямых приложений,
// чтобы звонки Яндекс.Телемоста работали по прямому WebRTC без обрывов, а весь трафик в VPN был защищён от утечек STUN.
func applyLayer0System(ctx *BuildContext, settings model.AppSettings) {
	// The dashboard uses an HTTP CONNECT request to our loopback proxy. It
	// must reach the selector before the client's own loop-prevention rule,
	// even if the default for other apps is direct. Never override TUN here.
	ctx.RouteRules = append(ctx.RouteRules, RouteRule{
		// Browsers can share mixed-in and must retain their own per-app route.
		ProcessName: []string{"myvpn", "MyVPN"},
		Inbound:     []string{"mixed-in"},
		Domain:      ExitIPHosts(),
		Port:        []uint16{443},
		Action:      "route",
		Outbound:    TagProxySelect,
	})

	loopProcesses := []string{
		"myvpn",
		"MyVPN",
		"myvpn-daemon",
		"sing-box",
	}
	var loopRegex []string

	if settings.OpenVPN.Enabled {
		// Включая OpenVPN Connect v3 для macOS, Tunnelblick, Viscosity и CLI openvpn
		loopProcesses = append(loopProcesses,
			"openvpn",
			"ovpnagent",
			"OpenVPN Connect",
			"OpenVPNHelper",
			"Tunnelblick",
			"openvpnstart",
		)
		loopRegex = append(loopRegex,
			`(?i)^/Applications/OpenVPN Connect\.app/.*`,
			`(?i)^/Library/Frameworks/OpenVPNConnect\.framework/.*`,
			`(?i)^/Applications/Tunnelblick\.app/.*`,
			`(?i)^/Applications/Viscosity\.app/.*`,
			`(?i).*/sbin/openvpn$`,
		)
	}
	appendProcessRules(ctx, RouteRule{Action: "route", Outbound: TagDirect}, loopProcesses, nil, loopRegex)

	// КРИТИЧНО: TUN поднимает fdfe:dcba:9875::1/126 (::/0) для защиты от утечек IPv6.
	// Отказ ДО sniff мгновенно сбрасывает IPv6 SYN до рукопожатия, и Safari/Chrome за 0 мс открывают dual-stack сайты по IPv4.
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
