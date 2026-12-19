package configgen

import (
	"strings"

	"myvpn/internal/dpi"
	"myvpn/internal/model"
	"myvpn/internal/rulescatalog"
)

// applyLayer2DPICoordination синхронизирует правила sing-box (DNS и прямой маршрут мимо VPN)
// с включёнными категориями и поштучными чекбоксами модуля обхода DPI.
func applyLayer2DPICoordination(ctx *BuildContext, settings model.AppSettings) {
	if !settings.DPI.Enabled {
		return
	}

	dnsStrategy := string(model.StrategyIPv4Only)
	if settings.DomainStrategy == model.StrategyPreferIPv6 {
		dnsStrategy = string(model.StrategyPreferIPv6)
	}
	ov := settings.RuleOverrides

	// Matching DNS lookups and application traffic use independent routes.
	dpiDNS := TagDNSDirect
	if settings.DPI.UseRemoteDNS {
		dpiDNS = TagDNSRemote
	}

	// 1. DNS for game services.
	if settings.DPI.EnableGames && settings.DPI.GameFilter != "off" {
		effGames := stripZapretCarets(rulescatalog.EffectiveList(rulescatalog.GroupDPIGames, dpi.GamingDomains, ov))
		if len(effGames) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: effGames,
				Action:       "route",
				Server:       dpiDNS,
				Strategy:     dnsStrategy,
			})
		}
	}

	if !settings.DPI.BypassVPNForDPI {
		return
	}

	// 2. Discord напрямую через DPI (с уважением к отдельным отключённым чекбоксом доменам — они возвращаются в VPN)
	if settings.DPI.EnableDiscord {
		disabledDiscord := stripZapretCarets(rulescatalog.DisabledBuiltinsList(rulescatalog.GroupDPIDiscord, dpi.DiscordDomains, ov))
		if len(disabledDiscord) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: disabledDiscord,
				Action:       "route",
				Server:       TagDNSRemote,
			})
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				DomainSuffix: disabledDiscord,
				Action:       "route",
				Outbound:     TagProxySelect,
			})
		}

		cleanDiscord := stripZapretCarets(rulescatalog.EffectiveList(rulescatalog.GroupDPIDiscord, dpi.DiscordDomains, ov))
		if len(cleanDiscord) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: cleanDiscord,
				Action:       "route",
				Server:       dpiDNS,
				Strategy:     dnsStrategy,
			})
			ctx.RouteRules = append(ctx.RouteRules,
				RouteRule{
					ProcessName: rulescatalog.BuiltinDPIDiscordProcesses,
					Action:      "route",
					Outbound:    TagDirect,
				},
				RouteRule{
					DomainSuffix: cleanDiscord,
					Action:       "route",
					Outbound:     TagDirect,
				},
			)
		}
	}

	// 3. YouTube: уходит мимо VPN в прямой DPI ТОЛЬКО если включена категория YouTube (с учётом чекбоксов)
	if settings.DPI.EnableYouTube {
		cleanYT := stripZapretCarets(rulescatalog.EffectiveList(rulescatalog.GroupDPIYouTube, dpi.YouTubeDomains, ov))
		if len(cleanYT) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: cleanYT,
				Action:       "route",
				Server:       dpiDNS,
				Strategy:     dnsStrategy,
			})
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				DomainSuffix: cleanYT,
				Action:       "route",
				Outbound:     TagDirect,
			})
		}
	}

	// 4. Пользовательские домены, добавленные в DPI (как через поле на вкладке DPI, так и через инспектор списков)
	var customDoms []string
	seen := map[string]bool{}
	for _, list := range [][]string{settings.DPI.CustomDomains, ov.AddedItems[rulescatalog.GroupDPIWeb]} {
		for _, d := range list {
			clean := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "^"), ".")
			if clean != "" && !strings.ContainsAny(clean, " \t/\\") && !seen[clean] {
				seen[clean] = true
				customDoms = append(customDoms, clean)
			}
		}
	}
	if len(customDoms) > 0 {
		ctx.DNSRules = append(ctx.DNSRules, DNSRule{
			DomainSuffix: customDoms,
			Action:       "route",
			Server:       dpiDNS,
			Strategy:     dnsStrategy,
		})
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			DomainSuffix: customDoms,
			Action:       "route",
			Outbound:     TagDirect,
		})
	}
}

func stripZapretCarets(list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		clean := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "^"), ".")
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}
