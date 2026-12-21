package openvpn

import (
	"fmt"
	"slices"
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

// LocalSnapshot only reads local OS state. In particular the service must
// never inspect user profile files or resolve hosts to obtain these inputs.
func LocalSnapshot() ([]RawAdapterInfo, map[string][]string) {
	return CollectRawAdapters(), readNRPTPolicies()
}

// DetectLiveOpenVPN adds gateway discovery in the interactive client only.
func DetectLiveOpenVPN(settings model.AppSettings) *configgen.OpenVPNRuntimeState {
	adapters, policies := LocalSnapshot()
	st := AnalyzeSnapshot(adapters, policies, settings)
	st.GatewayIPs = DiscoverGatewayIPs(settings)
	return st
}

// CollectRawAdapters reads Windows interface addresses, DNS and IPv4 routes.
func CollectRawAdapters() []RawAdapterInfo {
	routesByIf := readIPv4RoutesByInterface()
	var size uint32 = 32768
	for i := 0; i < 3 && size > 0; i++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_PREFIX, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err == windows.ERROR_NO_DATA {
			return []RawAdapterInfo{}
		}
		if err != nil {
			return nil
		}
		out := make([]RawAdapterInfo, 0)
		for aa := first; aa != nil; aa = aa.Next {
			if aa.IfIndex == 0 || aa.FirstUnicastAddress == nil {
				continue
			}
			var guid string
			if aa.AdapterName != nil {
				guid = windows.BytePtrToString(aa.AdapterName)
			}
			servers, suffixes := readInterfaceRegistryDNS(guid)
			out = append(out, adapterInfo(aa, guid, routesByIf[aa.IfIndex], servers, suffixes))
		}
		return out
	}
	return nil
}

func adapterInfo(aa *windows.IpAdapterAddresses, guid string, routes, registryServers, registrySuffixes []string) RawAdapterInfo {
	var prefixes, servers, suffixes []string
	for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
		if ua.Address.Sockaddr == nil {
			continue
		}
		if ip := ua.Address.IP().To4(); ip != nil {
			prefixes = append(prefixes, fmt.Sprintf("%s/%d", ip, ua.OnLinkPrefixLength))
		}
	}

	// OpenVPN may push effective DNS without updating NameServer. Never
	// append stale DHCP servers to a live resolver list as fallback.
	for ds := aa.FirstDnsServerAddress; ds != nil; ds = ds.Next {
		if ds.Address.Sockaddr != nil {
			if ip := ds.Address.IP(); ip != nil {
				servers = append(servers, ip.String())
			}
		}
	}
	if aa.FirstDnsServerAddress == nil {
		servers = registryServers
	}
	servers = resolverIPs(servers)
	if aa.DnsSuffix != nil {
		suffixes = append(suffixes, windows.UTF16PtrToString(aa.DnsSuffix))
	}
	for s := aa.FirstDnsSuffix; s != nil; s = s.Next {
		suffixes = append(suffixes, windows.UTF16ToString(s.String[:]))
	}
	suffixes = normalizeDomainSuffixes(suffixes)
	if len(suffixes) == 0 {
		suffixes = normalizeDomainSuffixes(registrySuffixes)
	}
	return RawAdapterInfo{
		FriendlyName: windows.UTF16PtrToString(aa.FriendlyName),
		Description:  windows.UTF16PtrToString(aa.Description),
		AdapterGUID:  guid,
		IfIndex:      aa.IfIndex,
		LUID:         aa.Luid,
		OperUp:       aa.OperStatus == windows.IfOperStatusUp,
		IPv4Prefixes: prefixes,
		RoutesCIDR:   routes,
		DNSServers:   servers,
		DNSSuffixes:  suffixes,
	}
}

func readIPv4RoutesByInterface() map[uint32][]string {
	var size uint32 = 16384
	for i := 0; i < 3 && size > 0; i++ {
		buf := make([]byte, size)
		ret, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if ret == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if ret != 0 || size > uint32(len(buf)) {
			return nil
		}
		return decodeIPv4Routes(buf[:size])
	}
	return nil
}

// Both REG_SZ and REG_MULTI_SZ appear in Windows DNS configuration.
func registryList(k registry.Key, field string) []string {
	values, _, err := k.GetStringsValue(field)
	if err != nil {
		value, _, err := k.GetStringValue(field)
		if err != nil {
			return nil
		}
		values = []string{value}
	}
	var out []string
	for _, value := range values {
		out = append(out, strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		})...)
	}
	return out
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

	servers := registryList(k, "NameServer")
	if len(servers) == 0 {
		servers = registryList(k, "DhcpNameServer")
	}
	suffixes := registryList(k, "Domain")
	if len(suffixes) == 0 {
		suffixes = registryList(k, "DhcpDomain")
	}
	return servers, append(suffixes, registryList(k, "SearchList")...)
}

func readNRPTPolicies() map[string][]string {
	// OpenVPN Connect installs local NRPT rules. A managed declaration for
	// the same namespace must never fall through to local resolver addresses.
	local := readNRPTKey(`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`)
	managed := readNRPTKey(`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`)
	for suffix, servers := range managed {
		local[suffix] = servers
	}
	return local
}

func readNRPTKey(base string) map[string][]string {
	policies := make(map[string][]string)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return policies
	}
	defer k.Close()

	subs, _ := k.ReadSubKeyNames(-1)
	slices.Sort(subs)
	for _, sub := range subs {
		if strings.HasPrefix(strings.ToLower(sub), "myvpn-") {
			continue
		}
		sk, err := registry.OpenKey(k, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names := registryList(sk, "Name")
		servers := registryList(sk, "GenericDNSServers")
		sk.Close()
		// Keep an empty managed declaration so it can supersede a local
		// rule. Only known work namespaces retain such entries later.
		addPolicy(policies, names, servers)
	}
	return policies
}
