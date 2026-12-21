package sim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"strings"
)

// SingBoxModel разбирает JSON-конфиг sing-box и эмулирует его конвейер DNS + TUN + Route.
type SingBoxModel struct {
	Enabled     bool
	HasTUN      bool
	TUNHasIPv6  bool
	TUNTag      string
	TUNExcluded []string
	MixedTags   []string
	DNSFinal    string
	DNSStrategy string
	DNSRules    ruleList[sbDNSRule]
	RouteFinal  string
	RouteRules  []sbRouteRule
}

// В JSON sing-box допускаются как одно значение, так и массив условий.
type listable[T any] []T

func (v *listable[T]) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		return json.Unmarshal(b, (*[]T)(v))
	}
	var item T
	if err := json.Unmarshal(b, &item); err != nil {
		return err
	}
	*v = []T{item}
	return nil
}

// Неизвестное условие нельзя молча отбросить: правило станет шире, чем в sing-box.
type ruleList[T any] []T

func (r *ruleList[T]) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode((*[]T)(r))
}

type sbDNSRule struct {
	MatchResponse bool             `json:"match_response"`
	ResponseCode  string           `json:"response_rcode"`
	Timeout       string           `json:"timeout"`
	DisableCache  bool             `json:"disable_cache"`
	Domain        listable[string] `json:"domain"`
	DomainSuffix  listable[string] `json:"domain_suffix"`
	DomainRegex   listable[string] `json:"domain_regex"`
	ProcessName   listable[string] `json:"process_name"`
	ProcessPath   listable[string] `json:"process_path"`
	ProcessRegex  listable[string] `json:"process_path_regex"`
	Action        string           `json:"action"`
	Server        string           `json:"server"`
	Strategy      string           `json:"strategy"`
}

type sbRouteRule struct {
	Inbound          listable[string] `json:"inbound"`
	Network          listable[string] `json:"network"`
	Protocol         listable[string] `json:"protocol"`
	IPVersion        int              `json:"ip_version"`
	IPIsPrivate      bool             `json:"ip_is_private"`
	IPCIDR           listable[string] `json:"ip_cidr"`
	Domain           listable[string] `json:"domain"`
	DomainSuffix     listable[string] `json:"domain_suffix"`
	DomainRegex      listable[string] `json:"domain_regex"`
	ProcessName      listable[string] `json:"process_name"`
	ProcessPath      listable[string] `json:"process_path"`
	ProcessPathRegex listable[string] `json:"process_path_regex"`
	Port             listable[uint16] `json:"port"`
	Action           string           `json:"action"`
	Outbound         string           `json:"outbound"`
}

// LoadSingBoxFromJSON валидирует конфиг через реальный `sing-box.exe check` (если передан путь) и строит модель правил.
func LoadSingBoxFromJSON(configBytes []byte, singBoxExePath string) (*SingBoxModel, error) {
	if singBoxExePath != "" {
		if err := checkConfig(singBoxExePath, configBytes); err != nil {
			return nil, err
		}
	}

	var doc struct {
		DNS struct {
			Rules    ruleList[sbDNSRule] `json:"rules"`
			Final    string              `json:"final"`
			Strategy string              `json:"strategy"`
		} `json:"dns"`
		Inbounds []struct {
			Type                string           `json:"type"`
			Tag                 string           `json:"tag"`
			Address             listable[string] `json:"address"`
			RouteExcludeAddress listable[string] `json:"route_exclude_address"`
		} `json:"inbounds"`
		Route struct {
			Rules ruleList[sbRouteRule] `json:"rules"`
			Final string                `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(configBytes, &doc); err != nil {
		return nil, err
	}

	if doc.Route.Final == "" || doc.DNS.Final == "" {
		return nil, fmt.Errorf("в конфигурации MyVPN отсутствует route.final или dns.final")
	}
	for i, r := range doc.Route.Rules {
		switch r.Action {
		case "route", "":
			if r.Outbound == "" {
				return nil, fmt.Errorf("route.rules[%d]: нет outbound", i)
			}
		case "resolve":
			// The client resolves work names inside the local proxy. Do not
			// silently accept a catch-all resolve or one meant for TUN.
			if len(r.Inbound) != 1 || r.Inbound[0] != "mixed-in" || r.Outbound != "" ||
				len(r.Domain)+len(r.DomainSuffix)+len(r.DomainRegex) == 0 || len(r.IPCIDR) != 0 || r.IPIsPrivate {
				return nil, fmt.Errorf("route.rules[%d]: unsupported resolve scope", i)
			}
		case "sniff", "hijack-dns", "reject":
		default:
			return nil, fmt.Errorf("route.rules[%d]: неподдерживаемое действие", i)
		}
		if !validRegexes(r.DomainRegex, r.ProcessPathRegex) {
			return nil, fmt.Errorf("route.rules[%d]: некорректное регулярное выражение", i)
		}
	}
	evaluating := false
	for i, r := range doc.DNS.Rules {
		if r.Action == "respond" {
			hasFilters := len(r.Domain)+len(r.DomainSuffix)+len(r.DomainRegex)+len(r.ProcessName)+len(r.ProcessPath)+len(r.ProcessRegex) > 0
			if !r.MatchResponse || (r.ResponseCode != "NOERROR" && r.ResponseCode != "NXDOMAIN") || !evaluating || hasFilters || r.Server != "" || r.Strategy != "" {
				return nil, fmt.Errorf("unsupported DNS response condition at %d", i)
			}
			continue
		}
		evaluating = r.Action == "evaluate"
		if r.MatchResponse || r.ResponseCode != "" || (r.Action != "reject" && ((r.Action != "" && r.Action != "route" && r.Action != "evaluate") || r.Server == "")) {
			return nil, fmt.Errorf("dns.rules[%d]: требуется route с сервером или reject", i)
		}
		if !validRegexes(r.DomainRegex, r.ProcessRegex) {
			return nil, fmt.Errorf("dns.rules[%d]: некорректное регулярное выражение", i)
		}
	}

	m := &SingBoxModel{
		Enabled:     true,
		DNSFinal:    doc.DNS.Final,
		DNSStrategy: doc.DNS.Strategy,
		DNSRules:    doc.DNS.Rules,
		RouteFinal:  doc.Route.Final,
		RouteRules:  doc.Route.Rules,
	}
	for _, inb := range doc.Inbounds {
		switch inb.Type {
		case "mixed":
			m.MixedTags = append(m.MixedTags, inb.Tag)
		case "tun":
			m.HasTUN = true
			m.TUNTag = inb.Tag
			m.TUNExcluded = inb.RouteExcludeAddress
			for _, addr := range inb.Address {
				if strings.Contains(addr, ":") {
					m.TUNHasIPv6 = true
				}
			}
		}
	}
	return m, nil
}

// ResolveDNS эмулирует DNS-запрос Windows (учитывая, что на Windows DNS-запрос шлёт системный svchost.exe / Dnscache,
// а не сам процесс игры!). Возвращает выбранный DNS-сервер, ответ AAAA и возможный reject.
func (m *SingBoxModel) ResolveDNS(domain string, hasAAAA bool) (server string, returnedIPv6 bool, rejected bool) {
	return m.resolveWithResponse(domain, hasAAAA, "NOERROR")
}

// Synthetic status of the evaluated primary resolver, without any packets.
func (m *SingBoxModel) resolveWithResponse(domain string, hasAAAA bool, rcode string) (string, bool, bool) {
	return m.resolveFor(domain, hasAAAA, rcode, "svchost.exe", `C:\Windows\System32\svchost.exe`)
}

func (m *SingBoxModel) resolveFor(domain string, hasAAAA bool, rcode, process, processPath string) (string, bool, bool) {
	if domain == "" {
		return "", false, false
	}
	if m == nil || !m.Enabled {
		return "isp-dns", false, false
	}
	cleanDom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	strategy := m.DNSStrategy

	evaluated := ""
	for _, r := range m.DNSRules {
		if r.Action == "respond" {
			if evaluated != "" && r.ResponseCode == rcode {
				return evaluated, rcode == "NOERROR" && hasAAAA && strategy != "ipv4_only" && m.TUNHasIPv6, false
			}
			continue
		}
		evaluated = ""
		if !matchProc(process, processPath, r.ProcessName, r.ProcessPath, r.ProcessRegex) {
			continue
		}
		if !matchDomainConditions(cleanDom, r.Domain, r.DomainSuffix, r.DomainRegex) {
			continue
		}
		if r.Action == "evaluate" {
			evaluated = r.Server
			continue
		}
		if r.Action == "reject" {
			return "reject", false, true
		}
		srv := r.Server
		st := r.Strategy
		if st == "" {
			st = strategy
		}
		return srv, hasAAAA && st != "ipv4_only" && m.TUNHasIPv6, false
	}

	return m.DNSFinal, hasAAAA && strategy != "ipv4_only" && m.TUNHasIPv6, false
}

// EvaluateRoute прогоняет пакет через route.rules sing-box, отслеживая ловушку принятия TCPv6 до/после sniff!
func (m *SingBoxModel) EvaluateRoute(req FlowRequest, ipVer int, destIP string) (outbound string, matchedDesc string, afterSniff bool) {
	return m.evaluateRoute(req, ipVer, destIP, &FlowTrace{})
}

func (m *SingBoxModel) evaluateRoute(req FlowRequest, ipVer int, destIP string, tr *FlowTrace) (outbound string, matchedDesc string, afterSniff bool) {
	if m == nil || !m.Enabled {
		return "direct", "vpn-off", false
	}
	sniffed := false
	parsedIP := net.ParseIP(destIP)
	cleanDom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Domain)), ".")
	inbound := m.TUNTag
	mixed := req.MixedInbound != ""
	if mixed {
		inbound = req.MixedInbound
		// CONNECT передаёт имя сразу, IP назначения при этом ещё не выбран.
		if cleanDom != "" {
			parsedIP, ipVer = nil, 0
		}
	} else if parsedIP != nil && matchCIDRStrings(parsedIP, m.TUNExcluded) {
		return "direct", "route-exclude-address", false
	}

	for idx, r := range m.RouteRules {
		if len(r.Inbound) != 0 && !slices.Contains(r.Inbound, inbound) {
			continue
		}
		if len(r.Network) != 0 && !slices.Contains(r.Network, strings.ToLower(req.Network)) {
			continue
		}
		if len(r.Protocol) > 0 && (!sniffed || !slices.Contains(r.Protocol, strings.ToLower(req.L7Proto))) {
			continue
		}
		if r.IPVersion != 0 && r.IPVersion != ipVer {
			continue
		}
		if len(r.Port) > 0 && !slices.Contains(r.Port, req.DestPort) {
			continue
		}
		if !matchProc(req.ProcessName, req.ProcessPath, r.ProcessName, r.ProcessPath, r.ProcessPathRegex) {
			continue
		}
		// Домены и сети назначения образуют одну группу альтернатив. До
		// срабатывания sniff для TUN доступны только IP-условия.
		hasDomain := len(r.Domain)+len(r.DomainSuffix)+len(r.DomainRegex) != 0
		if hasDomain || r.IPIsPrivate || len(r.IPCIDR) > 0 {
			domainMatch := hasDomain && (mixed || sniffed) && cleanDom != "" && matchDomainConditions(cleanDom, r.Domain, r.DomainSuffix, r.DomainRegex)
			ipMatch := parsedIP != nil && (r.IPIsPrivate && parsedIP.IsPrivate() || matchCIDRStrings(parsedIP, r.IPCIDR))
			if !domainMatch && !ipMatch {
				continue
			}
		}
		switch r.Action {
		case "resolve":
			// CONNECT supplies the hostname. Only a matched resolve action
			// consults the configured DNS rules before the outbound is chosen.
			var blocked bool
			tr.DNSServerUsed, tr.DNSReturnedIPv6, blocked = m.resolveFor(cleanDom, req.DestIPv6 != "", "NOERROR", req.ProcessName, req.ProcessPath)
			if blocked {
				return "reject", "dns-reject", sniffed
			}
			parsedIP = net.ParseIP(destIP)
			continue
		case "sniff":
			sniffed = true
			continue
		case "hijack-dns":
			return "hijack-dns", fmt.Sprintf("rule#%d(hijack-dns)", idx), sniffed
		case "reject":
			return "reject", fmt.Sprintf("rule#%d(reject)", idx), sniffed
		default:
			return r.Outbound, fmt.Sprintf("rule#%d(%s)", idx, r.Outbound), sniffed
		}
	}
	return m.RouteFinal, "final(" + m.RouteFinal + ")", sniffed
}

func matchDomainConditions(dom string, exacts, suffixes, regexes []string) bool {
	if len(exacts) == 0 && len(suffixes) == 0 && len(regexes) == 0 {
		return true
	}
	for _, e := range exacts {
		if dom == strings.ToLower(strings.TrimSpace(e)) {
			return true
		}
	}
	for _, suf := range suffixes {
		s := strings.ToLower(strings.TrimSpace(suf))
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, ".") {
			if strings.HasSuffix(dom, s) {
				return true
			}
		} else {
			if dom == s || strings.HasSuffix(dom, "."+s) {
				return true
			}
		}
	}
	for _, rx := range regexes {
		if re, err := regexp.Compile(rx); err == nil && re.MatchString(dom) {
			return true
		}
	}
	return false
}

func validRegexes(groups ...[]string) bool {
	for _, group := range groups {
		for _, rx := range group {
			if _, err := regexp.Compile(rx); err != nil {
				return false
			}
		}
	}
	return true
}

func matchProc(procName, procPath string, names, paths, regexes []string) bool {
	// Элементы одного поля объединяются через ИЛИ. Сами process_name,
	// process_path и process_path_regex — независимые обязательные условия.
	if len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool {
		return strings.EqualFold(procName, strings.TrimSpace(n))
	}) {
		return false
	}
	clean := func(s string) string { return path.Clean(strings.ReplaceAll(s, `\`, "/")) }
	if len(paths) > 0 && !slices.ContainsFunc(paths, func(p string) bool {
		return procPath != "" && strings.EqualFold(clean(procPath), clean(p))
	}) {
		return false
	}
	return len(regexes) == 0 || slices.ContainsFunc(regexes, func(rx string) bool {
		re, err := regexp.Compile(rx)
		return procPath != "" && err == nil && re.MatchString(strings.ReplaceAll(procPath, "/", `\`))
	})
}

func matchCIDRStrings(ip net.IP, cidrs []string) bool {
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}
