package openvpn

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

var (
	modIphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = modIphlpapi.NewProc("GetIpForwardTable")
)

// RawAdapterInfo описывает снимок сетевого адаптера Windows (удобен и для реального чтения, и для мок-тестов).
type RawAdapterInfo struct {
	FriendlyName string   `json:"friendly_name"`
	Description  string   `json:"description"`
	AdapterGUID  string   `json:"adapter_guid"`
	IfIndex      uint32   `json:"if_index"`
	OperUp       bool     `json:"oper_up"`
	IPv4Prefixes []string `json:"ipv4_prefixes"`
	RoutesCIDR   []string `json:"routes_cidr"`
	DNSServers   []string `json:"dns_servers"`
	DNSSuffixes  []string `json:"dns_suffixes"`
}

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

// DetectLiveOpenVPN считывает адаптеры/маршруты/реестр Windows и выделяет состояние активного OpenVPN.
func DetectLiveOpenVPN(settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	adapters := CollectRawAdapters()
	st := analyzeAdapters(adapters, readNRPTPolicies(), settings)
	st.GatewayIPs = DiscoverGatewayIPs(settings)
	return st
}

// AnalyzeAdapters чистая детерминированная функция анализа (тестируется на моках без трогания живой сети).
func AnalyzeAdapters(adapters []RawAdapterInfo, nrptDomains, nrptDNS []string, settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	policies := make(map[string][]string)
	addPolicy(policies, nrptDomains, nrptDNS)
	return analyzeAdapters(adapters, policies, settings)
}

func analyzeAdapters(adapters []RawAdapterInfo, policies map[string][]string, settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	ourTun := strings.ToLower(strings.TrimSpace(settings.TunName))
	if ourTun == "" {
		ourTun = "deffron-tun"
	}
	explicitName := strings.ToLower(strings.TrimSpace(settings.OpenVPN.AdapterName))

	var chosen *RawAdapterInfo
	for i := range adapters {
		a := &adapters[i]
		if !a.OperUp || len(a.IPv4Prefixes) == 0 {
			continue
		}
		fnLower := strings.ToLower(a.FriendlyName)
		if fnLower == ourTun || fnLower == "myvpn-tun" || fnLower == "deffron-tun" || fnLower == "tun0" || fnLower == "hiddify" || hasPrefixInSubnet(a.IPv4Prefixes, "172.20.0.") || hasPrefixInSubnet(a.IPv4Prefixes, "172.19.0.") {
			continue
		}
		if explicitName != "" {
			if fnLower == explicitName {
				chosen = a
				break
			}
			continue
		}
		if looksLikeOpenVPNAdapter(a.FriendlyName, a.Description) {
			chosen = a
			break
		}
	}

	if chosen == nil {
		return &configgen.OpenVPNRuntimeState{AdapterUp: false}
	}

	var cidrs []string
	// Добавляем собственную подсеть интерфейса OpenVPN
	for _, pStr := range chosen.IPv4Prefixes {
		if p, err := netip.ParsePrefix(pStr); err == nil && p.Bits() >= 8 && p.Bits() <= 30 {
			cidrs = append(cidrs, p.Masked().String())
		}
	}
	// Добавляем специфичные маршруты адаптера, отбрасывая 0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1 и служебный мусор
	for _, rStr := range chosen.RoutesCIDR {
		if isUsableCorporateCIDR(rStr) {
			cidrs = append(cidrs, rStr)
		}
	}

	dnsList := orderedServers(chosen.DNSServers)
	allServers := slices.Clone(dnsList)
	suffixes := slices.Clone(chosen.DNSSuffixes)
	for suffix, servers := range policies {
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
		DomainResolvers: policies,
	}
}

func looksLikeOpenVPNAdapter(friendly, desc string) bool {
	combined := strings.ToLower(friendly + " | " + desc)
	keywords := []string{"openvpn", "ovpn-dco", "data channel offload", "tap-windows"}
	for _, kw := range keywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func isUsableCorporateCIDR(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	// Отсекаем дефолтные маршруты (/0) и redirect-gateway def1 (0.0.0.0/1, 128.0.0.0/1),
	// иначе весь интернет уйдёт в рабочий VPN вместо нашего!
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

// CollectRawAdapters читает живую таблицу интерфейсов, IPv4-маршрутов и реестр DNS на Windows.
func CollectRawAdapters() []RawAdapterInfo {
	routesByIf := readIPv4RoutesByInterface()

	var size uint32 = 32768
	var buf []byte
	var lastErr error
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		lastErr = windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_PREFIX, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if lastErr == nil {
			break
		}
		if lastErr != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
	}
	if lastErr != nil || len(buf) == 0 {
		return nil
	}

	var out []RawAdapterInfo
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		guid := ""
		if aa.AdapterName != nil {
			guid = windows.BytePtrToString(aa.AdapterName)
		}
		var prefixes []string
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip := ua.Address.IP(); ip != nil && ip.To4() != nil {
				prefixes = append(prefixes, fmt.Sprintf("%s/%d", ip.To4().String(), ua.OnLinkPrefixLength))
			}
		}
		dnsServers, suffixes := readInterfaceRegistryDNS(guid)
		if aa.DnsSuffix != nil {
			if sfx := strings.TrimSpace(windows.UTF16PtrToString(aa.DnsSuffix)); sfx != "" {
				suffixes = append(suffixes, sfx)
			}
		}
		out = append(out, RawAdapterInfo{
			FriendlyName: windows.UTF16PtrToString(aa.FriendlyName),
			Description:  windows.UTF16PtrToString(aa.Description),
			AdapterGUID:  guid,
			IfIndex:      aa.IfIndex,
			OperUp:       aa.OperStatus == windows.IfOperStatusUp,
			IPv4Prefixes: prefixes,
			RoutesCIDR:   routesByIf[aa.IfIndex],
			DNSServers:   dnsServers,
			DNSSuffixes:  suffixes,
		})
	}
	return out
}

func readIPv4RoutesByInterface() map[uint32][]string {
	res := make(map[uint32][]string)
	var size uint32 = 16384
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		ret, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if ret == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if ret != 0 || len(buf) < 4 {
			return res
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibIPForwardRow{})
		offset := uintptr(4)
		for idx := uint32(0); idx < count && offset+rowSize <= uintptr(len(buf)); idx++ {
			row := (*mibIPForwardRow)(unsafe.Pointer(&buf[offset]))
			offset += rowSize
			ip := intToIPv4(row.ForwardDest)
			mask := net.IPMask(intToIPv4(row.ForwardMask).To4())
			ones, bits := mask.Size()
			if bits == 32 {
				res[row.ForwardIfIndex] = append(res[row.ForwardIfIndex], fmt.Sprintf("%s/%d", ip.String(), ones))
			}
		}
		break
	}
	return res
}

func intToIPv4(v uint32) net.IP {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3])
}

func readInterfaceRegistryDNS(guid string) ([]string, []string) {
	if guid == "" {
		return nil, nil
	}
	path := `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\` + guid
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return nil, nil
	}
	defer k.Close()

	var servers, suffixes []string
	for _, field := range []string{"NameServer", "DhcpNameServer"} {
		// An explicit adapter override supersedes the cached DHCP servers.
		if len(servers) != 0 {
			break
		}
		if val, _, err := k.GetStringValue(field); err == nil && val != "" {
			for _, part := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				if net.ParseIP(strings.TrimSpace(part)) != nil {
					servers = append(servers, strings.TrimSpace(part))
				}
			}
		}
	}
	for _, field := range []string{"Domain", "DhcpDomain", "SearchList"} {
		if val, _, err := k.GetStringValue(field); err == nil && val != "" {
			for _, part := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					suffixes = append(suffixes, trimmed)
				}
			}
		}
	}
	return servers, suffixes
}

func addPolicy(policies map[string][]string, names, servers []string) {
	for _, suffix := range normalizeDomainSuffixes(names) {
		policies[suffix] = orderedServers(append(policies[suffix], servers...))
	}
}

func readNRPTPolicies() map[string][]string {
	base := `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	subs, _ := k.ReadSubKeyNames(-1)
	policies := make(map[string][]string)
	slices.Sort(subs)
	for _, sub := range subs {
		if strings.HasPrefix(sub, "MyVPN-") {
			continue
		}
		sk, err := registry.OpenKey(k, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _, err := sk.GetStringsValue("Name")
		if err != nil {
			if name, _, err := sk.GetStringValue("Name"); err == nil {
				names = []string{name}
			}
		}
		var servers []string
		if srv, _, err := sk.GetStringValue("GenericDNSServers"); err == nil && srv != "" {
			for _, part := range strings.FieldsFunc(srv, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
				if net.ParseIP(strings.TrimSpace(part)) != nil {
					servers = append(servers, strings.TrimSpace(part))
				}
			}
		}
		sk.Close()
		addPolicy(policies, names, servers)
	}
	return policies
}

func normalizeDomainSuffixes(raw []string) []string {
	var clean []string
	for _, s := range raw {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
		if s == "" || s == "." || s == "localdomain" {
			continue
		}
		if !strings.HasPrefix(s, ".") {
			s = "." + s
		}
		clean = append(clean, s)
	}
	return uniqueSortedStrings(clean)
}

func uniqueSortedStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
