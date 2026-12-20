package configgen

import (
	"strings"

	"myvpn/internal/model"
	"myvpn/internal/rulescatalog"
)

// Emit explicit rejections before allows, keeping the same DNS and route
// order. A broad app exclusion must not turn a block into a direct route.
func applyExplicitRules(ctx *BuildContext, settings model.AppSettings) {
	for _, block := range []bool{true, false} {
		for _, rule := range settings.CustomRules {
			if !rule.Enabled || (rule.Outbound == "block") != block {
				continue
			}
			if value := strings.TrimSpace(rule.Value); value != "" {
				applySingleCustomRule(ctx, rule.Match, value, rule.Outbound, dnsStrategy(settings.DomainStrategy))
			}
		}
	}
	ov := settings.RuleOverrides
	// 1.5. Защита зарубежных ИИ / кодексов от .ru-пингов и регионального детекта при включённом DirectRu
	if settings.DirectRu && settings.BlockForeignRuMirrors {
		aiBlocked := rulescatalog.EffectiveList(rulescatalog.GroupAIRuBlock, rulescatalog.BuiltinForeignAISquatterRu, ov)
		if len(aiBlocked) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: aiBlocked,
				Action:       "reject",
			})
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				DomainSuffix: aiBlocked,
				Action:       "reject",
			})
		}

		techProxied := rulescatalog.EffectiveList(rulescatalog.GroupTechRuVPN, rulescatalog.BuiltinForeignTechRuVPN, ov)
		if len(techProxied) > 0 {
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: techProxied,
				Action:       "route",
				Server:       TagDNSRemote,
			})
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				DomainSuffix: techProxied,
				Action:       "route",
				Outbound:     TagProxySelect,
			})
		}
	}
}

func applyRegionalRules(ctx *BuildContext, settings model.AppSettings) {
	ov := settings.RuleOverrides
	// 2. Тумблер «Прямое подключение для .ru / РФ»:
	// Используем отдельный российский DNS-резолвер (77.88.8.8 напрямую) и строго ipv4_only (если пользователь не выбрал IPv6),
	// чтобы браузеры никогда не получали AAAA/HTTPS-ipv6hint записи (2a02:6b8::) для прямого выхода на IPv4-only провайдерах РФ.
	ruDNSStrategy := string(model.StrategyIPv4Only)
	if settings.DomainStrategy == model.StrategyPreferIPv6 {
		ruDNSStrategy = string(model.StrategyPreferIPv6)
	}

	if settings.DirectRu {
		effRuDomains := rulescatalog.EffectiveList(rulescatalog.GroupRuDirectDomains, rulescatalog.BuiltinRuDirectSuffixes, ov)
		effRuCIDRs := normalizeCIDRSlice(rulescatalog.EffectiveList(rulescatalog.GroupRuDirectCIDRs, rulescatalog.BuiltinRuDirectCIDRs, ov))

		if len(effRuDomains) > 0 {
			ensureRuGeoDNSServer(ctx)
			ctx.DNSRules = append(ctx.DNSRules, DNSRule{
				DomainSuffix: effRuDomains,
				Action:       "route",
				Server:       TagDNSRu,
				Strategy:     ruDNSStrategy,
			})
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				DomainSuffix: effRuDomains,
				Action:       "route",
				Outbound:     TagDirect,
			})
		}
		if len(effRuCIDRs) > 0 {
			ctx.RouteRules = append(ctx.RouteRules, RouteRule{
				IPCIDR:   effRuCIDRs,
				Action:   "route",
				Outbound: TagDirect,
			})
		}
	} else if settings.PerApp.Mode == model.PerAppWhitelist {
		ensureRuGeoDNSServer(ctx)
		ctx.DNSRules = append(ctx.DNSRules, DNSRule{
			DomainSuffix: []string{".ru", ".su", ".xn--p1ai"},
			Action:       "route",
			Server:       TagDNSRu,
			Strategy:     ruDNSStrategy,
		})
	}
}

func normalizeCIDRSlice(raw []string) []string {
	var out []string
	for _, c := range raw {
		v := strings.TrimSpace(c)
		if v == "" {
			continue
		}
		if !strings.Contains(v, "/") {
			if strings.Contains(v, ":") {
				v += "/128"
			} else {
				v += "/32"
			}
		}
		out = append(out, v)
	}
	return out
}

func ensureRuGeoDNSServer(ctx *BuildContext) {
	for _, srv := range ctx.DNSServers {
		if srv["tag"] == TagDNSRu {
			return
		}
	}
	ctx.DNSServers = append(ctx.DNSServers, map[string]any{
		"type":   "udp",
		"tag":    TagDNSRu,
		"server": "77.88.8.8",
	})
}

func applySingleCustomRule(ctx *BuildContext, matchType, value, target, strategy string) {
	var routeAction, outboundTag, dnsAction, dnsServer string
	switch target {
	case "direct":
		routeAction, outboundTag = "route", TagDirect
		dnsAction, dnsServer = "route", TagDNSDirect
	case "block":
		routeAction = "reject"
		dnsAction = "reject"
		strategy = "" // reject has no resolution strategy in sing-box 1.14.10.
	default:
		routeAction, outboundTag = "route", TagProxySelect
		dnsAction, dnsServer = "route", TagDNSRemote
	}

	switch matchType {
	case "domain":
		ctx.DNSRules = append(ctx.DNSRules, DNSRule{
			Domain: []string{value}, Action: dnsAction, Server: dnsServer, Strategy: strategy,
		})
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			Domain: []string{value}, Action: routeAction, Outbound: outboundTag,
		})
	case "domain_suffix":
		ctx.DNSRules = append(ctx.DNSRules, DNSRule{
			DomainSuffix: []string{value}, Action: dnsAction, Server: dnsServer, Strategy: strategy,
		})
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			DomainSuffix: []string{value}, Action: routeAction, Outbound: outboundTag,
		})
	case "ip_cidr":
		if !strings.Contains(value, "/") {
			if strings.Contains(value, ":") {
				value += "/128"
			} else {
				value += "/32"
			}
		}
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			IPCIDR: []string{value}, Action: routeAction, Outbound: outboundTag,
		})
	}
}
