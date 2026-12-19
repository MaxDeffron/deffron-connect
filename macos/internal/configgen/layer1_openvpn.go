package configgen

import (
	"slices"
	"strings"

	"myvpn/internal/model"
)

// applyLayer1OpenVPN формирует слой совместимости с корпоративным OpenVPN (Этап 2).
func applyLayer1OpenVPN(ctx *BuildContext, settings model.AppSettings, ovpn *OpenVPNRuntimeState) {
	if !settings.OpenVPN.Enabled {
		return
	}

	ctx.DisableStrictRoute = true

	// КРИТИЧНО для 2FA/SSO в OpenVPN Connect: исключаем внешний IP самого сервера OpenVPN (например vpn.example.org)
	// из маршрутов нашего Wintun ДАЖЕ ДО ТОГО, как адаптер OpenVPN поднялся!
	// Тогда сокет ovpnagent.exe сразу биндится к физической сетевой карте и НЕ рвётся при обновлении маршрутов!
	if ovpn != nil {
		var gwCIDRs []string
		if ovpn.ServerIP != "" {
			gwCIDRs = append(gwCIDRs, normalizeCIDR(ovpn.ServerIP))
		}
		for _, g := range ovpn.GatewayIPs {
			if norm := normalizeCIDR(g); norm != "" {
				gwCIDRs = append(gwCIDRs, norm)
			}
		}
		gwCIDRs = dedupStrings(gwCIDRs)
		if len(gwCIDRs) > 0 {
			ctx.RouteExcludeAddress = append(ctx.RouteExcludeAddress, gwCIDRs...)
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				IPCIDR:   gwCIDRs,
				Action:   "route",
				Outbound: TagDirect,
			})
		}
	}

	if ovpn == nil || !ovpn.AdapterUp || ovpn.InterfaceName == "" {
		return
	}

	var allCIDRs []string
	for _, c := range ovpn.RoutesCIDR {
		if norm := normalizeCIDR(c); norm != "" {
			allCIDRs = append(allCIDRs, norm)
		}
	}
	for _, c := range settings.OpenVPN.CustomCIDRs {
		if norm := normalizeCIDR(c); norm != "" {
			allCIDRs = append(allCIDRs, norm)
		}
	}
	allCIDRs = dedupStrings(allCIDRs)

	if len(allCIDRs) > 0 {
		ctx.RouteExcludeAddress = append(ctx.RouteExcludeAddress, allCIDRs...)
	}

	ctx.ExtraOutbounds = append(ctx.ExtraOutbounds, map[string]any{
		"type":           "direct",
		"tag":            TagDirectOVPN,
		"bind_interface": ovpn.InterfaceName,
	})

	if len(allCIDRs) > 0 {
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			IPCIDR:   allCIDRs,
			Action:   "route",
			Outbound: TagDirectOVPN,
		})
	}

	var corpSuffixes []string
	for _, s := range append(slices.Clone(ovpn.DNSSuffixes), settings.OpenVPN.CustomDomains...) {
		s = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, "*")))
		if s != "" && s != "." {
			corpSuffixes = append(corpSuffixes, s)
		}
	}
	corpSuffixes = dedupStrings(corpSuffixes)

	if len(ovpn.DNSServers) > 0 {
		ctx.DNSServers = append(ctx.DNSServers, map[string]any{
			"type":   "udp",
			"tag":    TagDNSOVPN,
			"server": ovpn.DNSServers[0],
			"detour": TagDirectOVPN,
		})
		if len(corpSuffixes) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: corpSuffixes,
				Action:       "route",
				Server:       TagDNSOVPN,
				Strategy:     string(settings.DomainStrategy),
			})
		}
		ctx.DNSRules = append(ctx.DNSRules,
			DNSRule{
				Domain:       []string{"localhost"},
				DomainSuffix: []string{".localhost"},
				Action:       "route",
				Server:       TagDNSDirect,
			},
			DNSRule{
				DomainRegex: []string{`^[^.]+$`},
				Action:      "route",
				Server:      TagDNSOVPN,
				Strategy:    string(settings.DomainStrategy),
			},
		)
	}

	if len(corpSuffixes) > 0 {
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			DomainSuffix: corpSuffixes,
			Action:       "route",
			Outbound:     TagDirectOVPN,
		})
	}
	ctx.RouteRules = append(ctx.RouteRules,
		RouteRule{
			Domain:       []string{"localhost"},
			DomainSuffix: []string{".localhost"},
			Action:       "route",
			Outbound:     TagDirect,
		},
		RouteRule{
			DomainRegex: []string{`^[^.]+$`},
			Action:      "route",
			Outbound:    TagDirectOVPN,
		},
	)
}

func normalizeCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "/") {
		if strings.Contains(s, ":") {
			return s + "/128"
		}
		return s + "/32"
	}
	return s
}

func dedupStrings(in []string) []string {
	var out []string
	for _, s := range in {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
