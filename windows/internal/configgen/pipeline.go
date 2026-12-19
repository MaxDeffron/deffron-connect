package configgen

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"myvpn/internal/model"
)

var ErrPortConflict = errors.New("Порты локального прокси и API должны отличаться")
var ErrInvalidDNS = errors.New("Проверьте адрес и порт DNS-сервера")

// BuildInput собирает входные параметры генератора конфига sing-box.
type BuildInput struct {
	Settings        model.AppSettings
	Nodes           []model.Node
	SelectedNodeTag string // "auto" или конкретный Tag ноды
	CacheFilePath   string
	LogFilePath     string
	OpenVPNState    *OpenVPNRuntimeState
}

// BuildJSON генерирует отформатированный JSON-конфиг для официального sing-box v1.14+.
func BuildJSON(in BuildInput) ([]byte, error) {
	cfg, err := BuildStruct(in)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// BuildStruct собирает типизированную структуру SingConfig через послойный конвейер правил.
func BuildStruct(in BuildInput) (*SingConfig, error) {
	if len(in.Nodes) == 0 {
		return nil, fmt.Errorf("в профиле нет ни одного сервера для генерации конфига")
	}

	settings := in.Settings
	if settings.MixedPort == 0 {
		settings.MixedPort = 20808
	}
	if settings.ClashAPIPort == 0 {
		settings.ClashAPIPort = 29090
	}
	if settings.MixedPort == settings.ClashAPIPort {
		return nil, ErrPortConflict
	}
	if settings.MTU == 0 {
		settings.MTU = 9000
	}
	if settings.TunName == "" {
		settings.TunName = "deffron-tun"
	}

	// 1. Строим outbounds и endpoints из списка нод профиля
	var nodeOutbounds []map[string]any
	var endpoints []Endpoint
	var allNodeTags []string

	for _, n := range in.Nodes {
		outMap, ep, err := buildNodeOutboundOrEndpoint(n, settings)
		if err != nil {
			return nil, err
		}
		allNodeTags = append(allNodeTags, n.Tag)
		if ep != nil {
			endpoints = append(endpoints, *ep)
		} else {
			nodeOutbounds = append(nodeOutbounds, outMap)
		}
	}

	// First match wins. Preserve loop protection, OpenVPN and the opt-in
	// regional exception, then let explicit app choices beat automatic DPI.
	bctx := &BuildContext{}
	applyLayer0System(bctx, settings)
	applyLayer1OpenVPN(bctx, settings, in.OpenVPNState)
	applyExplicitRules(bctx, settings)
	if settings.PerApp.Mode == model.PerAppBlacklist {
		applyLayer2PerApp(bctx, settings)
	}
	applyRegionalRules(bctx, settings)
	if settings.PerApp.Mode == model.PerAppWhitelist {
		applyLayer2PerApp(bctx, settings)
	}
	applyLayer2DPICoordination(bctx, settings)
	if err := applyLayer4Final(bctx, settings); err != nil {
		return nil, err
	}

	// 3. Собираем Inbounds (TUN и/или локальный Mixed прокси)
	var inbounds []Inbound
	enableTUN := settings.Mode == model.ModeTUN || settings.Mode == model.ModeTUNAndProxy
	if enableTUN {
		strict := settings.StrictRoute && !bctx.DisableStrictRoute
		inbounds = append(inbounds, Inbound{
			Type:                "tun",
			Tag:                 "tun-in",
			InterfaceName:       settings.TunName,
			Address:             []string{"172.20.0.1/30", "fdfe:dcba:9875::1/126"},
			MTU:                 settings.MTU,
			AutoRoute:           true,
			StrictRoute:         strict,
			RouteExcludeAddress: bctx.RouteExcludeAddress,
		})
	}

	// Mixed-inbound поднимаем всегда на 127.0.0.1 (для локальных инструментов и режима системного прокси).
	// Примечание: системный прокси HKCU выставляет сам UI-клиент через netguard, а не служба SYSTEM!
	inbounds = append(inbounds, Inbound{
		Type:       "mixed",
		Tag:        "mixed-in",
		Listen:     "127.0.0.1",
		ListenPort: settings.MixedPort,
	})

	// The app manages both selectors. A urltest group would probe the entire
	// subscription even when periodic checks are disabled.
	selectorMembers := append([]string{TagAutoBest}, allNodeTags...)
	defaultChoice := TagAutoBest
	if in.SelectedNodeTag != "" && in.SelectedNodeTag != TagAutoBest {
		for _, t := range allNodeTags {
			if t == in.SelectedNodeTag {
				defaultChoice = t
				break
			}
		}
	}

	autoChoice := AutoNodeTag(in.Nodes)
	var outbounds []map[string]any
	outbounds = append(outbounds,
		map[string]any{
			"type":                        "selector",
			"tag":                         TagProxySelect,
			"outbounds":                   selectorMembers,
			"default":                     defaultChoice,
			"interrupt_exist_connections": true,
		},
		map[string]any{
			"type":                        "selector",
			"tag":                         TagAutoBest,
			"outbounds":                   allNodeTags,
			"default":                     autoChoice,
			"interrupt_exist_connections": true,
		},
	)
	outbounds = append(outbounds, nodeOutbounds...)
	outbounds = append(outbounds, bctx.ExtraOutbounds...)
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  TagDirect,
	})

	// 5. Собираем финальный DNS и финальный маршрут:
	// При активном Per-App (Whitelist/Blacklist) или гибридном DPI FakeDNS принудительно выключен
	// (защита от проблемы svchost.exe / Dnscache и требование реальных IP для ipset WinDivert).
	perAppActive := settings.PerApp.Mode == model.PerAppWhitelist || settings.PerApp.Mode == model.PerAppBlacklist
	useFakeIP := settings.EnableFakeDNS && !perAppActive && !settings.DPI.Enabled

	finalDNS := TagDNSRemote
	if useFakeIP {
		bctx.DNSRules = append(bctx.DNSRules, DNSRule{
			Action:       "route",
			Server:       TagDNSFake,
			DisableCache: true,
		})
	}

	finalRouteOutbound := TagProxySelect
	if settings.PerApp.Mode == model.PerAppWhitelist {
		finalRouteOutbound = TagDirect
	}

	resolverStrategy := dnsStrategy(settings.DomainStrategy)
	// Как в hiddify-core: пока пользователь явно не включил IPv6 (prefer_ipv6), клиентским приложениям
	// отдаём только A-записи (ipv4_only), чтобы dual-stack сайты (mail.yandex.ru и др.) не ломились в IPv6.
	clientDNSStrategy := resolverStrategy
	if settings.DomainStrategy == model.StrategyPreferIPv4 || settings.DomainStrategy == "" {
		clientDNSStrategy = string(model.StrategyIPv4Only)
	}

	cachePath := defaultStr(in.CacheFilePath, "cache.db")
	// A cache file also persists selector changes, which would otherwise
	// override the user's preference on reconnect. FakeIP is the only feature
	// that needs persistence. Isolate it from other profiles' selectors.
	cache := &CacheFileConfig{Enabled: useFakeIP, Path: cachePath, StoreFakeIP: useFakeIP}
	if useFakeIP {
		h := sha256.New()
		fmt.Fprintf(h, "%q %q\n", defaultChoice, autoChoice)
		for _, n := range in.Nodes {
			fmt.Fprintf(h, "%q %q %q %q %d\n", n.ID, n.Tag, n.Protocol, n.Server, n.Port)
		}
		cache.CacheID = fmt.Sprintf("selectors-%x", h.Sum(nil)[:16])
	}
	// sing-box 1.14 rejects legacy rule-level strategy anywhere in a DNS
	// configuration using response evaluation. Keep the global strategy.
	if slices.ContainsFunc(bctx.DNSRules, func(r DNSRule) bool { return r.Action == "evaluate" }) {
		for i := range bctx.DNSRules {
			bctx.DNSRules[i].Strategy = ""
		}
	}
	cfg := &SingConfig{
		Log: &LogConfig{
			Level:     defaultStr(settings.LogLevel, "info"),
			Output:    in.LogFilePath,
			Timestamp: true,
		},
		DNS: &DNSConfig{
			Servers:  bctx.DNSServers,
			Rules:    bctx.DNSRules,
			Final:    finalDNS,
			Strategy: clientDNSStrategy,
		},
		Inbounds:  inbounds,
		Endpoints: endpoints,
		Outbounds: outbounds,
		Route: &RouteConfig{
			AutoDetectInterface: enableTUN,
			FindProcess:         true,
			DefaultDomainResolver: &DomainResolverRef{
				Server:   TagDNSDirect,
				Strategy: resolverStrategy,
			},
			Rules: bctx.RouteRules,
			Final: finalRouteOutbound,
		},
		Experimental: &ExperimentalConfig{
			CacheFile: cache,
			ClashAPI: &ClashAPIConfig{
				ExternalController: fmt.Sprintf("127.0.0.1:%d", settings.ClashAPIPort),
				Secret:             settings.ClashAPISecret,
			},
		},
	}

	return cfg, nil
}

// AutoNodeTag makes a deterministic initial choice without network traffic.
// Keep subscription order for ties and prefer untested servers to failed ones.
func AutoNodeTag(nodes []model.Node) string {
	if len(nodes) == 0 {
		return ""
	}
	best := &nodes[0]
	for i := 1; i < len(nodes); i++ {
		ms, prev := nodes[i].LastPingMs, best.LastPingMs
		if ms > 0 && (prev <= 0 || ms < prev) || ms == 0 && prev < 0 {
			best = &nodes[i]
		}
	}
	return best.Tag
}

// An unspecified strategy leaves address selection to sing-box.
func dnsStrategy(strategy model.DomainStrategy) string {
	if strategy == model.StrategyAsIs {
		return ""
	}
	return string(strategy)
}
