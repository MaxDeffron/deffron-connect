package openvpn

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// RawAdapterInfo is a local OS snapshot. FriendlyName can be changed by the user.
type RawAdapterInfo struct {
	FriendlyName string   `json:"friendly_name"`
	Description  string   `json:"description"`
	AdapterGUID  string   `json:"adapter_guid"`
	IfIndex      uint32   `json:"if_index"`
	LUID         uint64   `json:"luid"`
	OperUp       bool     `json:"oper_up"`
	IPv4Prefixes []string `json:"ipv4_prefixes"`
	RoutesCIDR   []string `json:"routes_cidr"`
	DNSServers   []string `json:"dns_servers"`
	DNSSuffixes  []string `json:"dns_suffixes"`
}

// Windows numbers duplicate driver descriptions with " #2", " #3", etc.
// Do not match a substring, an alias, or an arbitrary suffix.
func driverDescription(description string) string {
	base, number, found := strings.Cut(description, " #")
	if found {
		n, err := strconv.ParseUint(number, 10, 32)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != number {
			return ""
		}
	}
	return base
}

// DriverKind identifies known descriptions. A caller granting permissions
// must also check the live interface identity, type and hardware flags.
func DriverKind(description string) string {
	switch driverDescription(description) {
	case "OpenVPN Data Channel Offload":
		return "dco"
	case "TAP-Windows Adapter V9 for OpenVPN Connect":
		return "tap"
	default:
		return "other"
	}
}

func eligibleAdapter(a *RawAdapterInfo, tunName string) bool {
	name := strings.ToLower(strings.TrimSpace(a.FriendlyName))
	if !a.OperUp || name == "" || strings.EqualFold(name, strings.TrimSpace(tunName)) ||
		name == "myvpn-tun" || name == "deffron-tun" || name == "tun0" ||
		strings.Contains(name, "hiddify") || strings.Contains(strings.ToLower(a.Description), "hiddify") {
		return false
	}
	hasAddress := false
	for _, value := range a.IPv4Prefixes {
		p, err := netip.ParsePrefix(value)
		if err != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() {
			continue
		}
		ip := p.Addr().As4()
		if ip[0] == 172 && (ip[1] == 19 || ip[1] == 20) && ip[2] == 0 {
			return false
		}
		if ip[0] != 0 && ip[0] < 224 {
			hasAddress = true
		}
	}
	return hasAddress
}

// SelectAdapterStatus keeps the routing and protection layers on the same
// interface. Only an explicit name can select generic TAP or Wintun for
// routing. Those adapters never qualify for the trusted driver exception.
func SelectAdapterStatus(adapters []RawAdapterInfo, settings model.AppSettings) (*RawAdapterInfo, string) {
	requested := strings.TrimSpace(settings.OpenVPN.AdapterName)
	var selected *RawAdapterInfo
	unsupported := false
	for i := range adapters {
		a := &adapters[i]
		if requested != "" && !strings.EqualFold(a.FriendlyName, requested) {
			continue
		}
		if !eligibleAdapter(a, settings.TunName) {
			continue
		}
		if DriverKind(a.Description) == "other" {
			if requested == "" {
				if strings.Contains(strings.ToLower(a.FriendlyName+" "+a.Description), "openvpn") {
					unsupported = true
				}
				continue
			}
			if desc := driverDescription(a.Description); desc != "Wintun Userspace Tunnel" && desc != "TAP-Windows Adapter V9" {
				return nil, "unsupported"
			}
		}
		if selected != nil {
			return nil, "ambiguous"
		}
		selected = a
	}
	if selected != nil {
		if DriverKind(selected.Description) == "other" {
			return selected, "unsupported"
		}
		return selected, "ok"
	}
	if unsupported {
		return nil, "unsupported"
	}
	return nil, "down"
}

// SelectAdapter returns nil when automatic selection would require guessing.
func SelectAdapter(adapters []RawAdapterInfo, settings model.AppSettings) *RawAdapterInfo {
	a, _ := SelectAdapterStatus(adapters, settings)
	return a
}

// AnalyzeAdapters accepts a single resolver set for all provided namespaces.
func AnalyzeAdapters(adapters []RawAdapterInfo, nrptDomains, nrptDNS []string, settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	policies := make(map[string][]string)
	addPolicy(policies, nrptDomains, nrptDNS)
	st := AnalyzeSnapshot(adapters, policies, settings)
	if st.AdapterUp && len(nrptDNS) == 0 {
		// Legacy callers also pass known corporate suffixes without a policy.
		st.DNSSuffixes = normalizeDomainSuffixes(append(st.DNSSuffixes, nrptDomains...))
	}
	return st
}

func adapterPrefixes(a *RawAdapterInfo) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, s := range a.IPv4Prefixes {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Bits() >= 8 && p.Bits() <= 31 && usableCorporatePrefix(p) {
			prefixes = append(prefixes, p.Masked())
		}
	}
	for _, s := range a.RoutesCIDR {
		if p, err := netip.ParsePrefix(s); err == nil && usableCorporatePrefix(p) {
			prefixes = append(prefixes, p.Masked())
		}
	}
	return prefixes
}

// ScopedResolvers restricts system-wide NRPT namespaces to servers on the
// selected adapter. Never use generated DNS host exclusions, user-supplied
// routes or a default/def1 route as proof that a resolver belongs to it.
func ScopedResolvers(a *RawAdapterInfo, policies map[string][]string) map[string][]string {
	if a == nil || len(policies) == 0 {
		return nil
	}
	prefixes := adapterPrefixes(a)
	assigned := resolverIPs(a.DNSServers)
	scoped := make(map[string][]string)
	for name, servers := range policies {
		var reachable []string
		for _, server := range resolverIPs(servers) {
			ip := netip.MustParseAddr(server)
			if slices.Contains(assigned, server) || slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				reachable = append(reachable, server)
			}
		}
		if len(reachable) > 0 {
			addPolicy(scoped, []string{name}, reachable)
		}
	}
	return scoped
}

// A known work namespace may lose its dedicated servers during reconnect.
// Keep an empty rule to reject it instead of trying the adapter's default
// DNS. Do not claim unrelated namespaces or their broader parent domains.
func workPolicies(a *RawAdapterInfo, policies map[string][]string, custom []string) map[string][]string {
	scoped := ScopedResolvers(a, policies)
	if len(policies) == 0 {
		return nil
	}
	known := normalizeDomainSuffixes(append(slices.Clone(a.DNSSuffixes), custom...))
	for suffix := range scoped {
		known = append(known, suffix)
	}
	for raw := range policies {
		for _, suffix := range normalizeDomainSuffixes([]string{raw}) {
			if _, ok := scoped[suffix]; ok {
				continue
			}
			for _, zone := range known {
				if strings.HasSuffix(suffix, zone) {
					scoped[suffix] = nil
					break
				}
			}
		}
	}
	if len(scoped) == 0 {
		return nil
	}
	return scoped
}

// AnalyzeSnapshot builds routing state without reading the OS or resolving
// gateway addresses. Resolver order matters, even when IP strings sort differently.
func AnalyzeSnapshot(adapters []RawAdapterInfo, policies map[string][]string, settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	chosen, status := SelectAdapterStatus(adapters, settings)
	if chosen == nil {
		st := &configgen.OpenVPNRuntimeState{}
		if status == "ambiguous" || status == "unsupported" {
			st.Driver = "other"
		}
		return st
	}
	var cidrs []string
	for _, p := range adapterPrefixes(chosen) {
		cidrs = append(cidrs, p.String())
	}
	policies = workPolicies(chosen, policies, settings.OpenVPN.CustomDomains)

	dnsList := resolverIPs(chosen.DNSServers)
	allServers := slices.Clone(dnsList)
	suffixes := slices.Clone(chosen.DNSSuffixes)
	for suffix, servers := range policies {
		suffixes = append(suffixes, suffix)
		allServers = append(allServers, servers...)
	}
	for _, ip := range resolverIPs(allServers) {
		addr := netip.MustParseAddr(ip)
		cidrs = append(cidrs, netip.PrefixFrom(addr, addr.BitLen()).String())
	}
	return &configgen.OpenVPNRuntimeState{
		AdapterUp:       true,
		InterfaceName:   chosen.FriendlyName,
		InterfaceIndex:  chosen.IfIndex,
		InterfaceLUID:   chosen.LUID,
		Driver:          DriverKind(chosen.Description),
		RoutesCIDR:      uniqueSortedStrings(cidrs),
		DNSServers:      dnsList,
		DNSSuffixes:     normalizeDomainSuffixes(suffixes),
		DomainResolvers: policies,
	}
}

func usableCorporatePrefix(p netip.Prefix) bool {
	// Ignore both the default route and redirect-gateway def1's two halves.
	if !p.IsValid() || p.Bits() <= 1 || p.Addr().Is4In6() {
		return false
	}
	addr := p.Masked().Addr()
	if !addr.IsGlobalUnicast() {
		return false
	}
	return !addr.Is4() || (addr.As4()[0] != 0 && addr.As4()[0] < 224)
}

// GetIpForwardTable returns a DWORD count followed by MIB_IPFORWARDROW
// records. The destination and mask are in network order, other DWORDs in
// native little endian. Never consume a partial table during a VPN change.
func decodeIPv4Routes(buf []byte) map[uint32][]string {
	const rowSize = 14 * 4
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf)
	buf = buf[4:]
	if uint64(count) > uint64(len(buf)/rowSize) {
		return nil
	}
	result := make(map[uint32][]string)
	for range count {
		row := buf[:rowSize]
		buf = buf[rowSize:]
		index := binary.LittleEndian.Uint32(row[16:20])
		kind := binary.LittleEndian.Uint32(row[20:24])
		if index == 0 || (kind != 3 && kind != 4) { // DIRECT or INDIRECT
			continue
		}
		ones, bits := net.IPMask(row[4:8]).Size()
		if bits != 32 {
			continue
		}
		prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte(row[:4])), ones).Masked()
		if usableCorporatePrefix(prefix) {
			result[index] = append(result[index], prefix.String())
		}
	}
	return result
}

func resolverIPs(values []string) []string {
	var out []string
	for _, value := range values {
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || ip.Zone() != "" {
			continue
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() {
			continue
		}
		switch ip.String() {
		case "fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3":
			// Legacy Windows placeholder resolvers on unconfigured adapters.
			continue
		}
		out = append(out, ip.String())
	}
	return orderedServers(out)
}

func addPolicy(policies map[string][]string, names, servers []string) {
	for _, suffix := range normalizeDomainSuffixes(names) {
		policies[suffix] = resolverIPs(append(policies[suffix], servers...))
	}
}

func normalizeDomainSuffixes(raw []string) []string {
	var clean []string
	for _, s := range raw {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.Trim(strings.TrimPrefix(s, "*."), ".")
		if s == "" || s == "localdomain" || strings.ContainsAny(s, "*/\\: \t\r\n") {
			continue
		}
		clean = append(clean, "."+s)
	}
	return uniqueSortedStrings(clean)
}

func uniqueSortedStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok || s == "" {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
