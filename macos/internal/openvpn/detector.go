package openvpn

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// RawAdapterInfo описывает снимок сетевого интерфейса macOS (utunX / tunX / tapX).
type RawAdapterInfo struct {
	FriendlyName    string              `json:"friendly_name"`
	Description     string              `json:"description"`
	IfIndex         uint32              `json:"if_index"`
	OperUp          bool                `json:"oper_up"`
	PointToPoint    bool                `json:"point_to_point"`
	IPv4Prefixes    []string            `json:"ipv4_prefixes"`
	RoutesCIDR      []string            `json:"routes_cidr"`
	DNSServers      []string            `json:"dns_servers"`
	DNSSuffixes     []string            `json:"dns_suffixes"`
	DomainResolvers map[string][]string `json:"domain_resolvers,omitempty"`
}

// DetectLiveOpenVPN считывает интерфейсы utun*, таблицу маршрутов BSD/macOS и scutil --dns.
func DetectLiveOpenVPN(settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	st := AnalyzeAdapters(CollectRawAdapters(), settings)
	st.GatewayIPs = DiscoverGatewayIPs(settings)
	return st
}

// AnalyzeAdapters чистая детерминированная функция выделения активного корпоративного туннеля OpenVPN на macOS.
func AnalyzeAdapters(adapters []RawAdapterInfo, settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	ourTun := strings.ToLower(strings.TrimSpace(settings.TunName))
	explicitName := strings.ToLower(strings.TrimSpace(settings.OpenVPN.AdapterName))

	var chosen *RawAdapterInfo
	for i := range adapters {
		a := &adapters[i]
		// Системные utun0..utun3 Apple (iCloud / FindMy / BackToMyMac) имеют только fe80:: IPv6 и 0 IPv4-адресов -> сразу отсекаются!
		if !a.OperUp || len(a.IPv4Prefixes) == 0 {
			continue
		}
		fnLower := strings.ToLower(a.FriendlyName)
		// Отсекаем наш собственный utun sing-box (172.20.0.1/30) и типичные прокси-туннели Clash/Hiddify (172.19.0.x / 198.18.x.x)
		if (ourTun != "" && fnLower == ourTun) ||
			fnLower == "hiddify" ||
			hasPrefixInSubnet(a.IPv4Prefixes, "172.20.0.") ||
			hasPrefixInSubnet(a.IPv4Prefixes, "172.19.0.") ||
			hasPrefixInSubnet(a.IPv4Prefixes, "198.18.") {
			continue
		}
		if explicitName != "" {
			if fnLower == explicitName {
				chosen = a
				break
			}
			continue
		}
		if looksLikeMacOpenVPNInterface(a) {
			chosen = a
			break
		}
	}

	if chosen == nil {
		return &configgen.OpenVPNRuntimeState{AdapterUp: false}
	}

	var cidrs []string
	for _, pStr := range chosen.IPv4Prefixes {
		if p, err := netip.ParsePrefix(pStr); err == nil {
			if p.Bits() >= 8 && p.Bits() <= 30 {
				cidrs = append(cidrs, p.Masked().String())
			} else if p.Bits() == 32 && p.Addr().IsPrivate() {
				// Point-to-point utun на macOS часто возвращает /32 адрес клиента, а подсеть приходит через маршруты netstat
				cidrs = append(cidrs, p.String())
			}
		}
	}
	for _, rStr := range chosen.RoutesCIDR {
		if isUsableCorporateCIDR(rStr) {
			cidrs = append(cidrs, rStr)
		}
	}

	dnsList := orderedServers(chosen.DNSServers)
	allServers := slices.Clone(dnsList)
	suffixes := slices.Clone(chosen.DNSSuffixes)
	for suffix, servers := range chosen.DomainResolvers {
		suffixes = append(suffixes, suffix)
		allServers = append(allServers, servers...)
	}
	for _, dnsIP := range allServers {
		if addr, err := netip.ParseAddr(dnsIP); err == nil && addr.Zone() == "" {
			cidrs = append(cidrs, netip.PrefixFrom(addr, addr.BitLen()).String())
		}
	}

	return &configgen.OpenVPNRuntimeState{
		AdapterUp:       true,
		InterfaceName:   chosen.FriendlyName,
		RoutesCIDR:      uniqueSortedStrings(cidrs),
		DNSServers:      dnsList,
		DNSSuffixes:     normalizeDomainSuffixes(suffixes),
		DomainResolvers: chosen.DomainResolvers,
	}
}

func looksLikeMacOpenVPNInterface(a *RawAdapterInfo) bool {
	lower := strings.ToLower(a.FriendlyName + " " + a.Description)
	for _, prefix := range []string{"utun", "tun", "tap", "ovpn", "openvpn", "ppp"} {
		if strings.HasPrefix(lower, prefix) || strings.Contains(lower, prefix) {
			return true
		}
	}
	return a.PointToPoint
}

func isUsableCorporateCIDR(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	// Отсекаем дефолтные маршруты (/0) и redirect-gateway def1 (0.0.0.0/1, 128.0.0.0/1),
	// иначе весь интернет уйдёт в рабочий VPN вместо выбранного узла.
	if p.Bits() <= 1 {
		return false
	}
	addr := p.Addr()
	if addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.String() == "255.255.255.255" {
		return false
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 224 || b[0] == 255 || (b[0] == 169 && b[1] == 254) {
			return false
		}
	}
	return true
}

func hasPrefixInSubnet(prefixes []string, sub string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(p, sub) {
			return true
		}
	}
	return false
}

// CollectRawAdapters читает живые интерфейсы, маршруты netstat -rn -f inet и резолверы scutil --dns на macOS.
func CollectRawAdapters() []RawAdapterInfo {
	if runtime.GOOS != "darwin" {
		return nil
	}

	routesByIf := map[string][]string{}
	if out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output(); err == nil {
		routesByIf = ParseDarwinNetstatRoutes(string(out))
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var dnsByIf map[string]InterfaceDNS
	if out, err := exec.Command("/usr/sbin/scutil", "--dns").Output(); err == nil {
		names := make(map[int]string, len(ifaces))
		for _, iface := range ifaces {
			names[iface.Index] = iface.Name
		}
		dnsByIf = ParseDarwinScutilDNS(string(out), names)
	}

	var out []RawAdapterInfo
	for _, iface := range ifaces {
		isUp := iface.Flags&net.FlagUp != 0
		isP2P := iface.Flags&net.FlagPointToPoint != 0
		addrs, _ := iface.Addrs()
		var prefixes []string
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					ones, bits := ipNet.Mask.Size()
					if bits == 32 && ones > 0 {
						prefixes = append(prefixes, fmt.Sprintf("%s/%d", ip4.String(), ones))
					} else {
						prefixes = append(prefixes, ip4.String()+"/32")
					}
				}
			} else if ipAddr, ok := a.(*net.IPAddr); ok && ipAddr.IP != nil {
				if ip4 := ipAddr.IP.To4(); ip4 != nil {
					prefixes = append(prefixes, ip4.String()+"/32")
				}
			}
		}

		out = append(out, RawAdapterInfo{
			FriendlyName:    iface.Name,
			Description:     iface.Name,
			IfIndex:         uint32(iface.Index),
			OperUp:          isUp,
			PointToPoint:    isP2P,
			IPv4Prefixes:    prefixes,
			RoutesCIDR:      routesByIf[iface.Name],
			DNSServers:      dnsByIf[iface.Name].Servers,
			DNSSuffixes:     dnsByIf[iface.Name].Suffixes,
			DomainResolvers: dnsByIf[iface.Name].DomainResolvers,
		})
	}
	return out
}

// ParseDarwinNetstatRoutes разбирает вывод `netstat -rn -f inet` на macOS и разворачивает сокращённую BSD-запись подсетей
// Examples include `10.42/16`, `0/1` and `192.168.77`.
func ParseDarwinNetstatRoutes(output string) map[string][]string {
	res := make(map[string][]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dest, flags, netif := fields[0], fields[2], fields[3]
		if dest == "Destination" || dest == "Internet:" || strings.HasPrefix(flags, "W") {
			continue
		}
		// На macOS в новых версиях колонка Netif всегда 4-я (Destination Gateway Flags Netif [Expire])
		if len(fields) >= 5 && !strings.HasPrefix(netif, "utun") && !strings.HasPrefix(netif, "en") && !strings.HasPrefix(netif, "lo") && !strings.HasPrefix(netif, "tun") && !strings.HasPrefix(netif, "tap") {
			// На случай старого формата с колонками Refs/Use перед Netif
			for i := 3; i < len(fields); i++ {
				if strings.HasPrefix(fields[i], "utun") || strings.HasPrefix(fields[i], "tun") || strings.HasPrefix(fields[i], "tap") || strings.HasPrefix(fields[i], "en") {
					netif = fields[i]
					break
				}
			}
		}
		if cidr := ExpandBSDDestinationCIDR(dest); cidr != "" {
			res[netif] = append(res[netif], cidr)
		}
	}
	return res
}

// ExpandBSDDestinationCIDR преобразует BSD-сокращения IPv4 из macOS netstat в строгий CIDR для netip.ParsePrefix.
func ExpandBSDDestinationCIDR(dest string) string {
	s := strings.TrimSpace(dest)
	if s == "" || strings.Contains(s, ":") || strings.HasPrefix(s, "link#") {
		return ""
	}
	if s == "default" {
		return "0.0.0.0/0"
	}

	addrPart := s
	bits := -1
	if idx := strings.Index(s, "/"); idx != -1 {
		addrPart = s[:idx]
		b, err := strconv.Atoi(s[idx+1:])
		if err != nil || b < 0 || b > 32 {
			return ""
		}
		bits = b
	}

	octets := strings.Split(addrPart, ".")
	if len(octets) == 0 || len(octets) > 4 {
		return ""
	}
	var nums [4]int
	for i, oct := range octets {
		v, err := strconv.Atoi(oct)
		if err != nil || v < 0 || v > 255 {
			return ""
		}
		nums[i] = v
	}

	if bits < 0 {
		switch len(octets) {
		case 1:
			bits = 8
		case 2:
			bits = 16
		case 3:
			bits = 24
		case 4:
			bits = 32
		}
	}

	full := fmt.Sprintf("%d.%d.%d.%d/%d", nums[0], nums[1], nums[2], nums[3], bits)
	p, err := netip.ParsePrefix(full)
	if err != nil {
		return ""
	}
	return p.Masked().String()
}

// InterfaceDNS keeps default resolvers separate from domain-specific ones.
type InterfaceDNS struct {
	Servers         []string
	Suffixes        []string
	DomainResolvers map[string][]string
}

// ParseDarwinScutilDNS associates each resolver block with one interface.
// A private server address alone is not evidence of VPN ownership.
func ParseDarwinScutilDNS(output string, names map[int]string) map[string]InterfaceDNS {
	type block struct {
		iface   string
		domain  string
		search  []string
		servers []string
		order   int
	}
	var cur *block
	var blocks []block

	flush := func() {
		if cur != nil {
			blocks = append(blocks, *cur)
			cur = nil
		}
	}

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "resolver #") {
			flush()
			cur = &block{}
			continue
		}
		if cur == nil || line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)

		switch {
		case key == "domain":
			cur.domain = val
		case strings.HasPrefix(key, "search domain["):
			cur.search = append(cur.search, val)
		case strings.HasPrefix(key, "nameserver["):
			if addr, err := netip.ParseAddr(val); err == nil && addr.Zone() == "" && addr.Unmap().IsGlobalUnicast() {
				cur.servers = append(cur.servers, addr.Unmap().String())
			}
		case key == "order":
			cur.order, _ = strconv.Atoi(val)
		case key == "if_index":
			// scutil normally prints "18 (utun4)". Resolve bare indexes
			// against the same interface snapshot, ignoring stale bindings.
			index, label, _ := strings.Cut(val, "(")
			n, err := strconv.Atoi(strings.TrimSpace(index))
			if err != nil || n <= 0 {
				continue
			}
			cur.iface = strings.TrimSpace(strings.TrimSuffix(label, ")"))
			if names != nil {
				if cur.iface != "" && names[n] != cur.iface {
					cur.iface = ""
					continue
				}
				cur.iface = names[n]
			}
		}
	}
	flush()

	sort.SliceStable(blocks, func(i, j int) bool { return blocks[i].order < blocks[j].order })
	byInterface := make(map[string]InterfaceDNS)
	for _, b := range blocks {
		if b.iface == "" || len(b.servers) == 0 {
			continue
		}
		dns := byInterface[b.iface]
		if b.domain == "" || b.domain == "." {
			dns.Servers = orderedServers(append(dns.Servers, b.servers...))
		} else {
			domains := normalizeDomainSuffixes([]string{b.domain})
			if len(domains) == 0 {
				continue
			}
			if dns.DomainResolvers == nil {
				dns.DomainResolvers = make(map[string][]string)
			}
			// Preserve search names associated with a supplemental resolver
			// without making that resolver a fallback for unrelated names.
			for _, suffix := range append(domains, normalizeDomainSuffixes(b.search)...) {
				dns.DomainResolvers[suffix] = orderedServers(append(dns.DomainResolvers[suffix], b.servers...))
			}
			dns.Suffixes = append(dns.Suffixes, domains...)
		}
		dns.Suffixes = normalizeDomainSuffixes(append(dns.Suffixes, b.search...))
		byInterface[b.iface] = dns
	}
	return byInterface
}

func isReverseArpaDomain(d string) bool {
	lower := strings.ToLower(strings.TrimSpace(d))
	return strings.HasSuffix(lower, ".arpa") || strings.HasSuffix(lower, ".arpa.")
}

func normalizeDomainSuffixes(raw []string) []string {
	var out []string
	for _, s := range raw {
		clean := strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "*"), ".")
		if clean == "" || clean == "." || clean == "local" || isReverseArpaDomain(clean) {
			continue
		}
		out = append(out, "."+clean)
	}
	return uniqueSortedStrings(out)
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	cp := slices.Clone(in)
	sort.Strings(cp)
	var out []string
	for _, s := range cp {
		s = strings.TrimSpace(s)
		if s != "" && (len(out) == 0 || out[len(out)-1] != s) {
			out = append(out, s)
		}
	}
	return out
}
