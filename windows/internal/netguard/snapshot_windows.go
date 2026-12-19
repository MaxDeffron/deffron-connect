package netguard

import (
	"fmt"
	"net"
	"strings"
)

// AdapterSummary описывает безопасную сводку сетевого интерфейса для диагностики (без утечки публичных IP).
type AdapterSummary struct {
	Name      string   `json:"name"`
	Index     int      `json:"index"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
}

// CollectSafeAdapters собирает read-only список интерфейсов через стандартную библиотеку Go,
// маскируя любые публичные IP-адреса.
func CollectSafeAdapters() []AdapterSummary {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var result []AdapterSummary
	for _, iface := range ifaces {
		isUp := iface.Flags&net.FlagUp != 0
		if !isUp && !strings.Contains(strings.ToLower(iface.Name), "tun") && !strings.Contains(strings.ToLower(iface.Name), "vpn") {
			continue
		}
		addrs, _ := iface.Addrs()
		var maskedAddrs []string
		for _, a := range addrs {
			maskedAddrs = append(maskedAddrs, maskIfPublicCIDR(a.String()))
		}
		result = append(result, AdapterSummary{
			Name:      iface.Name,
			Index:     iface.Index,
			MTU:       iface.MTU,
			Up:        isUp,
			Addresses: maskedAddrs,
		})
	}
	return result
}

func maskIfPublicCIDR(cidr string) string {
	ipStr := cidr
	suffix := ""
	if idx := strings.Index(cidr, "/"); idx != -1 {
		ipStr = cidr[:idx]
		suffix = cidr[idx:]
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "<redacted>"
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return cidr
	}
	// Специальные виртуальные подсети TUN / FakeIP (198.18.0.0/15, CGNAT 100.64.0.0/10)
	if ip4 := ip.To4(); ip4 != nil {
		if (ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return cidr
		}
		return fmt.Sprintf("<public-ipv4>%s", suffix)
	}
	return fmt.Sprintf("<public-ipv6>%s", suffix)
}
