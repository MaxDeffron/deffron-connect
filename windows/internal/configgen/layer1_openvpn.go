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
		// Explicit work suffixes and the last connected profile's known
		// namespaces must not fall through to a public regional resolver.
		protected := slices.Clone(settings.OpenVPN.CustomDomains)
		if ovpn != nil {
			protected = append(protected, ovpn.ReservedDomains...)
		}
		rejectWorkDomains(ctx, protected)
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
		appendWorkDomainRoute(ctx, RouteRule{DomainSuffix: corpSuffixes})
	}
	ctx.RouteRules = append(ctx.RouteRules, RouteRule{
		Domain:       []string{"localhost"},
		DomainSuffix: []string{".localhost"},
		Action:       "route",
		Outbound:     TagDirect,
	})
	appendWorkDomainRoute(ctx, RouteRule{DomainRegex: []string{`^[^.]+$`}})
}

// CONNECT and SOCKS can supply a hostname without an IP. Resolve it through
// the ordered DNS rules before the direct outbound uses default_domain_resolver.
// TUN already has the destination IP and must not trigger another lookup.
func appendWorkDomainRoute(ctx *BuildContext, match RouteRule) {
	resolve := match
	resolve.Inbound, resolve.Action = []string{"mixed-in"}, "resolve"
	match.Action, match.Outbound = "route", TagDirectOVPN
	ctx.RouteRules = append(ctx.RouteRules, resolve, match)
}

func rejectWorkDomains(ctx *BuildContext, domains []string) {
	var zones []string
	for _, raw := range domains {
		if zone := corporateSuffix(raw); zone != "" {
			zones = append(zones, zone)
		}
	}
	if len(zones) == 0 {
		return
	}
	zones = dedupStrings(zones)
	ctx.DNSRules = append(ctx.DNSRules, DNSRule{Action: "reject", DomainSuffix: zones})
	ctx.RouteRules = append(ctx.RouteRules, RouteRule{Action: "reject", DomainSuffix: zones})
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
	// Sort missing and active policies together. An absent child policy
	// cannot inherit a broader work or regional resolver during reconnect.
	namespaces := make(map[string][]string, len(ovpn.DomainResolvers)+len(ovpn.ReservedDomains))
	for _, name := range ovpn.ReservedDomains {
		namespaces[corporateSuffix(name)] = nil
	}
	for name, servers := range ovpn.DomainResolvers {
		namespaces[corporateSuffix(name)] = servers
	}
	rejecting := false
	for _, servers := range namespaces {
		if len(servers) == 0 {
			rejecting = true
			break
		}
	}
	policies := slices.Sorted(maps.Keys(namespaces))
	slices.SortStableFunc(policies, func(a, b string) int {
		return len(b) - len(a)
	})
	for _, suffix := range policies {
		if suffix == "" {
			continue
		}
		if len(namespaces[suffix]) == 0 {
			rejectWorkDomains(ctx, []string{suffix})
			continue
		}
		// A valid child of a reserved parent must still be reachable.
		if rejecting {
			appendWorkDomainRoute(ctx, RouteRule{DomainSuffix: []string{suffix}})
		}
		suffixes = append(suffixes, suffix)
		appendCorporateRules(ctx, DNSRule{DomainSuffix: []string{suffix}}, register(namespaces[suffix]))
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
