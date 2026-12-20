package configgen

import (
	"maps"
	"slices"
	"strconv"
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

	corpSuffixes := corporateDNS(ctx, settings, ovpn)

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

// sing-box matches the apex and subdomains only when the suffix has no
// leading dot. Windows supplies a leading dot for namespace policies.
func corporateSuffix(s string) string {
	return strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "*"), ".")
}

func corporateDNS(ctx *BuildContext, settings model.AppSettings, ovpn *OpenVPNRuntimeState) []string {
	ctx.DNSRules = append(ctx.DNSRules, DNSRule{
		Domain: []string{"localhost"}, DomainSuffix: []string{".localhost"},
		Action: "route", Server: TagDNSDirect,
	})
	var suffixes []string
	for _, s := range append(slices.Clone(ovpn.DNSSuffixes), settings.OpenVPN.CustomDomains...) {
		if s := corporateSuffix(s); s != "" {
			suffixes = append(suffixes, s)
		}
	}

	// Reserve the original adapter tags first. A policy can reuse a server
	// without changing its priority or adding it as a default fallback.
	tags := make(map[string]string)
	register := func(servers []string) []string {
		var ordered []string
		for _, ip := range dedupStrings(servers) {
			if tags[ip] == "" {
				tag := TagDNSOVPN
				if len(tags) > 0 {
					tag += "-" + strconv.Itoa(len(tags)+1)
				}
				tags[ip] = tag
				ctx.DNSServers = append(ctx.DNSServers, map[string]any{
					"type": "udp", "tag": tag, "server": ip, "detour": TagDirectOVPN,
				})
			}
			ordered = append(ordered, tags[ip])
		}
		return ordered
	}
	defaults := register(ovpn.DNSServers)
	policies := slices.Sorted(maps.Keys(ovpn.DomainResolvers))
	slices.SortStableFunc(policies, func(a, b string) int {
		return len(corporateSuffix(b)) - len(corporateSuffix(a))
	})
	for _, key := range policies {
		suffix := corporateSuffix(key)
		if suffix == "" {
			continue
		}
		suffixes = append(suffixes, suffix)
		if servers := register(ovpn.DomainResolvers[key]); len(servers) > 0 {
			appendCorporateRules(ctx, DNSRule{DomainSuffix: []string{suffix}}, servers)
		}
	}
	suffixes = dedupStrings(suffixes)
	appendCorporateRules(ctx, DNSRule{DomainSuffix: suffixes, DomainRegex: []string{`^[^.]+$`}}, defaults)
	return suffixes
}

// A terminal route or rejection prevents a failed corporate query from
// continuing to broader rules or public DNS.
func appendCorporateRules(ctx *BuildContext, match DNSRule, servers []string) {
	if len(servers) == 0 {
		match.Action = "reject"
		ctx.DNSRules = append(ctx.DNSRules, match)
		return
	}
	for i, tag := range servers {
		rule := match
		rule.Server = tag
		if i == len(servers)-1 {
			rule.Action = "route"
			ctx.DNSRules = append(ctx.DNSRules, rule)
			break
		}
		rule.Action = "evaluate"
		rule.Timeout = "2s"
		ctx.DNSRules = append(ctx.DNSRules, rule,
			DNSRule{Action: "respond", MatchResponse: true, ResponseCode: "NOERROR"},
			DNSRule{Action: "respond", MatchResponse: true, ResponseCode: "NXDOMAIN"},
		)
	}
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
