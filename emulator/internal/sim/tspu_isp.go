package sim

import (
	"fmt"
	"net"
	"slices"
	"strings"
)

// TSPURule описывает поведение фильтра ТСПУ РКН на физическом канале провайдера.
type TSPURule struct {
	HardIPBlocked bool // полный бан по IP (например ChatGPT / Claude — никакой DPI не поможет, нужен только VPN)
	DPIBlocked    bool // блокировка по SNI / QUIC / игровому UDP (пробивается валидным DPI-desync или VPN)
}

// ClassifyTSPU классифицирует поток с точки зрения ТСПУ российского провайдера.
func ClassifyTSPU(req FlowRequest) TSPURule {
	d := strings.ToLower(req.Domain)
	switch {
	case strings.Contains(d, "openai.com"), strings.Contains(d, "chatgpt.com"), strings.Contains(d, "claude.ai"), strings.Contains(d, "anthropic.com"):
		return TSPURule{HardIPBlocked: true}
	case strings.Contains(d, "youtube.com"), strings.Contains(d, "googlevideo.com"), strings.Contains(d, "youtu.be"):
		return TSPURule{DPIBlocked: true}
	case strings.Contains(d, "discord.") || req.L7Proto == "discord" || req.L7Proto == "stun":
		return TSPURule{DPIBlocked: true}
	case strings.Contains(d, "psynet.gg"), strings.Contains(d, "epicgames."), strings.Contains(d, "rocketleague."), req.L7Proto == "game_udp":
		return TSPURule{DPIBlocked: true}
	default:
		return TSPURule{}
	}
}

// Engine объединяет топологию ПК, sing-box, WinDivert (winws) и ТСПУ провайдера.
type Engine struct {
	Host    HostEnv
	SingBox *SingBoxModel
	Winws   *WinwsModel
}

// TraceFlow проверяет один синтетический поток в заданной модели.
func (e *Engine) TraceFlow(req FlowRequest) FlowTrace {
	tr := FlowTrace{
		Flow:             req,
		SelectedIPFamily: 4,
		DeliveredOK:      true,
	}

	mixed := req.MixedInbound != ""
	if mixed {
		if req.Domain != "" {
			tr.SelectedIPFamily = 0
		}
		if e.SingBox == nil || !e.SingBox.Enabled || !slices.Contains(e.SingBox.MixedTags, req.MixedInbound) {
			tr.DeliveredOK = false
			tr.Issues = append(tr.Issues, "MIXED_INBOUND_REQUIRED: отсутствует локальный mixed-прокси для CONNECT")
			return tr
		}
	} else if e.SingBox != nil && e.SingBox.Enabled && !e.SingBox.HasTUN {
		tr.DeliveredOK = false
		tr.Issues = append(tr.Issues, "TUN_REQUIRED: невозможно проверить маршрут приложения без TUN")
		return tr
	}

	// CONNECT по имени и подключение к уже известному IP не вызывают Dnscache.
	var dnsRejected bool
	if mixed {
		tr.SingBoxOutbound, tr.SingBoxRuleMatch, _ = e.SingBox.evaluateRoute(req, tr.SelectedIPFamily, req.DestIPv4, &tr)
	} else if !req.PreResolved {
		tr.DNSServerUsed, tr.DNSReturnedIPv6, dnsRejected = e.SingBox.ResolveDNS(req.Domain, req.DestIPv6 != "")
	}
	if req.ExpectDNS != "" && req.ExpectDNS != tr.DNSServerUsed {
		tr.Issues = append(tr.Issues, fmt.Sprintf("UNEXPECTED_DNS_SERVER: ожидался %s", req.ExpectDNS))
	}
	if dnsRejected {
		tr.SingBoxOutbound = "reject"
		tr.SingBoxRuleMatch = "dns-reject"
		tr.DeliveredOK = false
		return tr
	}

	// Шаг 2. Выбор IPv6 vs IPv4 (Happy Eyeballs браузера при наличии ::/0 на TUN)
	destIP := req.DestIPv4
	if !mixed && tr.DNSReturnedIPv6 && req.DestIPv6 != "" {
		outV6, ruleV6, afterSniff := e.SingBox.EvaluateRoute(req, 6, req.DestIPv6)
		if outV6 == "reject" && !afterSniff {
			// Ранний отказ IPv6 допускает повторную попытку по IPv4.
			tr.SelectedIPFamily = 4
		} else {
			tr.SelectedIPFamily = 6
			destIP = req.DestIPv6
			tr.SingBoxOutbound = outV6
			tr.SingBoxRuleMatch = ruleV6
			if outV6 == "direct" && !e.Host.ISPSupportsIPv6 {
				tr.DeliveredOK = false
				tr.Issues = append(tr.Issues,
					"IPV6_POST_SNIFF_BLACKHOLE: TUN принял TCPv6-рукопожатие на sniff, браузер отменил IPv4, а direct упал на IPv4-only провайдере")
				return tr
			}
		}
	}

	// Шаг 3. Маршрутизация IPv4 или имени из CONNECT.
	if !mixed && tr.SelectedIPFamily != 6 {
		tr.SingBoxOutbound, tr.SingBoxRuleMatch, _ = e.SingBox.EvaluateRoute(req, tr.SelectedIPFamily, destIP)
	}

	// An exclusion delegates the decision to Windows. It is not by itself
	// evidence of either a physical exit or a working corporate adapter.
	if tr.SingBoxRuleMatch == "route-exclude-address" && e.Host.OpenVPNTapIfIdx > 0 &&
		e.Host.OpenVPNTapIfIdx != e.Host.PhysicalIfIdx && matchCIDRStrings(net.ParseIP(destIP), e.Host.OpenVPNRoutes) {
		tr.EgressIfIdx = e.Host.OpenVPNTapIfIdx
		tr.ViaWorkRoute = true
		return tr
	}
	switch tr.SingBoxOutbound {
	case "reject":
		tr.DeliveredOK = false
		return tr
	case "direct-ovpn":
		tr.EgressIfIdx = e.Host.OpenVPNTapIfIdx
		return tr
	case "direct", "proxy-select", "auto":
	default:
		tr.DeliveredOK = false
		tr.Issues = append(tr.Issues, "UNSUPPORTED_OUTBOUND: неизвестный маршрут MyVPN")
		return tr
	}

	// Вход в TUN предшествует выбору исходящего маршрута, включая direct.
	if !mixed && e.SingBox != nil && e.SingBox.Enabled && e.SingBox.HasTUN && tr.SingBoxRuleMatch != "route-exclude-address" {
		tr.EgressIfIdx = e.Host.MyVPNTunIfIdx
		if e.Winws != nil && e.Winws.KernelFilterMatches(e.Host.MyVPNTunIfIdx, "172.20.0.1", destIP, req.Network, req.DestPort) {
			if prof := e.Winws.MatchDesyncProfile(req.Network, destIP, req.DestPort, req.Domain, req.L7Proto); prof != nil {
				tr.TunCapturedByDPI = true
				tr.DPIProfileMatched = prof.Index
				tr.DPIDesyncMode = prof.DesyncModes
				tr.DPIFoolingMode = prof.Fooling
				tr.DeliveredOK = false
				tr.Issues = append(tr.Issues, fmt.Sprintf(
					"TUN_DPI_COLLISION: профиль #%d затрагивает трафик внутри deffron-tun (IfIdx=%d)",
					prof.Index, e.Host.MyVPNTunIfIdx,
				))
			}
		}
		if req.ExpectZeroDPI && tr.TunCapturedByDPI {
			tr.Issues = append(tr.Issues, "UNWANTED_DPI_TOUCH: неожиданная обработка пакета на интерфейсе TUN")
		}
	}
	if tr.SingBoxOutbound != "direct" {
		tr.TSPUBypassed = tr.DeliveredOK
		return tr
	}

	// Шаг 5. Прямой выход через физическую сетевую карту провайдера (VPN выключен ИЛИ приложение/сайт идёт мимо VPN -> direct)
	tr.EgressIfIdx = e.Host.PhysicalIfIdx

	// Проверяем совпадение с фильтром на физическом интерфейсе.
	if e.Winws != nil && e.Winws.KernelFilterMatches(e.Host.PhysicalIfIdx, "192.168.42.50", destIP, req.Network, req.DestPort) {
		if prof := e.Winws.MatchDesyncProfile(req.Network, destIP, req.DestPort, req.Domain, req.L7Proto); prof != nil {
			tr.PhysicalMatchedDPI = true
			tr.DPIProfileMatched = prof.Index
			tr.DPIDesyncMode = prof.DesyncModes
			tr.DPIFoolingMode = prof.Fooling

			if req.ExpectZeroDPI {
				tr.Issues = append(tr.Issues, fmt.Sprintf(
					"UNWANTED_DPI_CATEGORY_MATCH: категория должна быть выключена в DPI, но сработал профиль #%d (%s)",
					prof.Index, prof.DesyncModes,
				))
			}

			// КРИТИЧЕСКАЯ ПРОВЕРКА №2: Стратегии с --dpi-desync-fooling=ts (например ALT13) на Windows с выключенными TCP Timestamps!
			if req.Network == "tcp" && strings.Contains(prof.DesyncModes, "fake") && hasExactToken(prof.Fooling, "ts") && !e.Host.TCPTimestampsEnabled {
				tr.DeliveredOK = false
				tr.TSPUBypassed = false
				tr.Issues = append(tr.Issues, fmt.Sprintf(
					"FOOLING_TS_WITHOUT_OS_TIMESTAMPS: профиль #%d использует fooling=ts, TCP Timestamps отключены в модели",
					prof.Index,
				))
				return tr
			}
		}
	}

	// Шаг 6. Прохождение через ТСПУ РКН на канале провайдера
	tspu := ClassifyTSPU(req)
	if tspu.HardIPBlocked {
		tr.DeliveredOK = false
		tr.TSPUBypassed = false
		tr.Issues = append(tr.Issues, fmt.Sprintf(
			"HARD_IP_BLOCK_ON_DIRECT: в модели для %s задана блокировка по IP",
			req.Domain,
		))
		return tr
	}
	blocked := tspu.DPIBlocked && !tr.PhysicalMatchedDPI
	if req.Domain != "" && tr.DNSServerUsed == "dns-remote" {
		msg := "GEO_DNS_CDN_MISMATCH: прямой маршрут с DNS через VPN"
		// Регион CDN остаётся предупреждением при явном выборе DNS через VPN
		// для DPI или когда доставку уже блокирует ТСПУ.
		if blocked || req.RemoteDNSForDPI {
			tr.Warnings = append(tr.Warnings, msg)
		} else {
			tr.Issues = append(tr.Issues, msg)
		}
	}
	if blocked {
		tr.DeliveredOK = false
		tr.Issues = append(tr.Issues, fmt.Sprintf(
			"BLOCKED_BY_TSPU_NO_DPI: прямой пакет %s (%s:%d) заблокирован в модели без DPI",
			req.ProcessName, firstNonEmptyStr(req.Domain, destIP), req.DestPort,
		))
		return tr
	}

	tr.TSPUBypassed = tr.DeliveredOK
	return tr
}

func hasExactToken(csv, target string) bool {
	for _, p := range strings.Split(csv, ",") {
		if strings.EqualFold(strings.TrimSpace(p), target) {
			return true
		}
	}
	return false
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
