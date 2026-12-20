package app

import (
	"net/netip"
	"strings"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
	"myvpn/internal/openvpn"
)

// The desktop detects routing inputs. Only the privileged service can
// confirm which exceptions were committed to the active filter session.
func openVPNInfo(s model.AppSettings, st *configgen.OpenVPNRuntimeState, pending, active, unknown bool, g model.OpenVPNGuardInfo) model.OpenVPNLiveInfo {
	info := model.OpenVPNLiveInfo{Enabled: s.OpenVPN.Enabled}
	if !info.Enabled || s.DryRunMode {
		return info
	}
	info.AdapterUp, info.InterfaceName, info.Driver = st.AdapterUp, st.InterfaceName, st.Driver
	info.RoutesCount = len(st.RoutesCIDR)
	info.DNSServers, info.DNSSuffixes = st.DNSServers, st.DNSSuffixes

	dns := make(map[netip.Addr]struct{})
	zones := make(map[string]struct{})
	addServers := func(servers []string) {
		for _, raw := range servers {
			if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ip.Zone() == "" && !ip.IsUnspecified() {
				dns[ip.Unmap()] = struct{}{}
			}
		}
	}
	addZone := func(raw string) {
		name := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), "*.")
		if name != "" {
			zones[name] = struct{}{}
		}
	}
	addServers(st.DNSServers)
	for zone, servers := range st.DomainResolvers {
		addZone(zone)
		addServers(servers)
	}
	for _, list := range [][]string{st.DNSSuffixes, s.OpenVPN.CustomDomains} {
		for _, zone := range list {
			addZone(zone)
		}
	}
	info.DNSCount, info.DomainsCount = len(dns), len(zones)
	switch {
	case unknown:
		info.GuardState = "unknown"
	case !active:
		return info
	case pending:
		info.GuardState = "updating"
	case g.SnapshotID != "" && g.SnapshotID != openvpn.SnapshotID(st):
		info.GuardState = "unknown"
	case g.State == "unsupported":
		info.GuardState = "unsupported"
	case !st.AdapterUp && g.State == "waiting":
		info.GuardState = "waiting"
	case !st.AdapterUp || st.InterfaceIndex == 0 || st.InterfaceIndex != g.IfIndex ||
		st.InterfaceLUID == 0 || st.InterfaceLUID != g.IfLUID:
		info.GuardState = "unknown"
	case g.State == "no_routes" || g.State == "no_dns" || (g.State == "ready" && g.Routes > 0 && g.DNS > 0):
		info.GuardState, info.GuardRoutes, info.GuardDNS = g.State, g.Routes, g.DNS
	default:
		info.GuardState = "unknown"
	}
	return info
}
