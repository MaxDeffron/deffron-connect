package dpi

import (
	"encoding/binary"
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modIphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTbl = modIphlpapi.NewProc("GetIpForwardTable")
)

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

var virtualAdapterTokens = []string{
	"tun", "tap", "wintun", "myvpn", "hiddify", "sing", "openvpn", "dco",
	"wireguard", "vethernet", "wsl", "hyper-v", "vmware", "virtualbox", "vbox",
	"loopback", "tailscale", "zerotier", "radmin", "hamachi", "bluetooth", "npcap", "virtual",
}

// DetectPhysicalInterfaceIndex безопасно (read-only через Win32 GetAdaptersAddresses + GetIpForwardTable)
// определяет индекс реальной физической сетевой карты с выходом к домашнему роутеру (Ethernet / Wi-Fi).
// Не теряет карту при наличии OpenVPN TAP ("Подключение по локальной сети"), Wintun, VMware или Hyper-V,
// благодаря чему флаг --wf-iface=<idx> полностью изолирует виртуальный deffron-tun от WinDivert!
func DetectPhysicalInterfaceIndex() int {
	gatewayCandidates := queryGatewayPhysicalAdapters()
	routeMet := queryDefaultRouteMetrics()

	if len(gatewayCandidates) == 1 {
		return gatewayCandidates[0]
	}
	if len(gatewayCandidates) > 1 {
		bestIdx := gatewayCandidates[0]
		bestMetric := uint32(0xFFFFFFFF)
		for _, idx := range gatewayCandidates {
			if m, ok := routeMet[idx]; ok && m < bestMetric {
				bestMetric = m
				bestIdx = idx
			}
		}
		return bestIdx
	}

	// Резервный поиск по таблице маршрутизации 0.0.0.0/0 среди карт с 6-байтным MAC
	if len(routeMet) > 0 {
		physMAC := collectMACInterfaces()
		bestIdx := 0
		bestMetric := uint32(0xFFFFFFFF)
		for idx, m := range routeMet {
			if physMAC[idx] && m < bestMetric {
				bestMetric = m
				bestIdx = idx
			}
		}
		if bestIdx > 0 {
			return bestIdx
		}
	}
	return 0
}

func queryGatewayPhysicalAdapters() []int {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(32 * 1024)
	buf := make([]byte, size)
	err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	if err == windows.ERROR_BUFFER_OVERFLOW {
		buf = make([]byte, size)
		err = windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	}
	if err != nil {
		return nil
	}

	var out []int
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp {
			continue
		}
		// 6 = Ethernet (IF_TYPE_ETHERNET_CSMACD), 71 = Wi-Fi (IF_TYPE_IEEE80211)
		if aa.IfType != 6 && aa.IfType != 71 {
			continue
		}
		if aa.PhysicalAddressLength != 6 {
			continue
		}
		friendly := strings.ToLower(windows.UTF16PtrToString(aa.FriendlyName))
		desc := strings.ToLower(windows.UTF16PtrToString(aa.Description))
		if containsVirtualToken(friendly) || containsVirtualToken(desc) {
			continue
		}
		if !hasRealRouterGateway(aa.FirstGatewayAddress) {
			continue
		}
		out = append(out, int(aa.IfIndex))
	}
	return out
}

func hasRealRouterGateway(gw *windows.IpAdapterGatewayAddress) bool {
	for cur := gw; cur != nil; cur = cur.Next {
		if cur.Address.Sockaddr == nil {
			continue
		}
		sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(cur.Address.Sockaddr))
		if sa4.Family != windows.AF_INET {
			continue
		}
		ip := net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3]).To4()
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		// Отсекаем внутренние виртуальные шлюзы sing-tun / FakeIP
		if (ip[0] == 172 && (ip[1] == 19 || ip[1] == 20)) || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)) {
			continue
		}
		return true
	}
	return false
}

func queryDefaultRouteMetrics() map[int]uint32 {
	out := map[int]uint32{}
	var size uint32
	r1, _, _ := procGetIpForwardTbl.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 || (r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r1 != 0) {
		return out
	}
	buf := make([]byte, size)
	r2, _, _ := procGetIpForwardTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r2 != 0 || len(buf) < 4 {
		return out
	}
	numEntries := binary.LittleEndian.Uint32(buf[:4])
	rowSize := uint32(unsafe.Sizeof(mibIPForwardRow{}))
	offset := uint32(4)
	for i := uint32(0); i < numEntries && offset+rowSize <= uint32(len(buf)); i++ {
		row := (*mibIPForwardRow)(unsafe.Pointer(&buf[offset]))
		offset += rowSize
		// Ищем классический маршрут по умолчанию 0.0.0.0/0 (sing-tun и OpenVPN def1 ставят 0.0.0.0/1, т.е. mask != 0!)
		if row.ForwardDest != 0 || row.ForwardMask != 0 || row.ForwardNextHop == 0 {
			continue
		}
		var nh [4]byte
		binary.LittleEndian.PutUint32(nh[:], row.ForwardNextHop)
		if (nh[0] == 172 && (nh[1] == 19 || nh[1] == 20)) || nh[0] == 127 {
			continue
		}
		idx := int(row.ForwardIfIndex)
		if prev, exists := out[idx]; !exists || row.ForwardMetric1 < prev {
			out[idx] = row.ForwardMetric1
		}
	}
	return out
}

func collectMACInterfaces() map[int]bool {
	res := map[int]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return res
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		if !containsVirtualToken(strings.ToLower(ifc.Name)) {
			res[ifc.Index] = true
		}
	}
	return res
}

func containsVirtualToken(s string) bool {
	for _, tok := range virtualAdapterTokens {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

// IsOSTCPTimestampsEnabled пассивно (read-only) проверяет, включены ли RFC1323 TCP Timestamps в реестре Windows.
// По умолчанию в Windows 10/11 они отключены, из-за чего стратегии с --dpi-desync-fooling=ts (ALT13 и др.) рвут TLS без адаптации.
func IsOSTCPTimestampsEnabled() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("Tcp1323Opts")
	if err != nil {
		return false
	}
	return (val & 0x2) != 0
}
