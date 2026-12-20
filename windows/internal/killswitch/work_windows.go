package killswitch

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/windows"

	"myvpn/internal/model"
	"myvpn/internal/openvpn"
)

// The only client inputs used here are opt-in and an optional narrowing
// alias. Routes, DNS servers and interface identity come from Windows.
type workAccess struct {
	info   model.OpenVPNGuardInfo
	routes []netip.Prefix
	dns    []netip.Addr
}

func inspectWork(s model.AppSettings, adapters []openvpn.RawAdapterInfo, policies map[string][]string, readRow func(*windows.MibIfRow2) error) workAccess {
	var w workAccess
	if !s.OpenVPN.Enabled {
		return w
	}
	w.info.State = "unknown"
	if adapters == nil {
		return w // Could not take a snapshot.
	}
	// A caller-supplied TunName must not hide a competing adapter.
	var selector model.AppSettings
	selector.OpenVPN.Enabled = true
	selector.OpenVPN.AdapterName = s.OpenVPN.AdapterName
	a, selection := openvpn.SelectAdapterStatus(adapters, selector)
	switch selection {
	case "down":
		w.info.State = "waiting"
		return w
	case "unsupported", "ambiguous":
		w.info.State = "unsupported"
		return w
	}
	if selection != "ok" || a == nil || !a.OperUp || a.LUID == 0 || a.IfIndex == 0 || a.FriendlyName == "" {
		return w
	}
	// Interface indices can be recycled between the two calls. Verify
	// that the live MIB row still describes this exact active interface.
	row := windows.MibIfRow2{InterfaceLuid: a.LUID}
	if readRow(&row) != nil || row.InterfaceLuid != a.LUID || row.InterfaceIndex != a.IfIndex ||
		row.OperStatus != windows.IfOperStatusUp || windows.UTF16ToString(row.Description[:]) != a.Description ||
		!strings.EqualFold(windows.UTF16ToString(row.Alias[:]), a.FriendlyName) {
		return w
	}
	if !isOpenVPN(&row, s.OpenVPN.AdapterName) {
		w.info.State = "unsupported"
		return w
	}
	w.info.IfIndex, w.info.IfLUID = a.IfIndex, a.LUID
	w.routes = privateRoutes(a)
	if len(w.routes) == 0 {
		w.info.State = "no_routes"
		return w
	}
	w.dns = workResolvers(a, adapters, openvpn.ScopedResolvers(a, policies), w.routes)
	// Only the compiled policy can confirm a usable service AppID and
	// security descriptor. The guard publishes counts after commit.
	w.info.State = "no_dns"
	return w
}

var rfc1918 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// LocalSnapshot currently provides IPv4 routes only. Restrict the entire
// prefix to an RFC 1918 network, even if its first IP looks private.
func privateRoutes(a *openvpn.RawAdapterInfo) []netip.Prefix {
	var routes []netip.Prefix
	add := func(raw string, onLink bool) {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || (!onLink && p != p.Masked()) || (onLink && p.Bits() == 32) {
			return
		}
		// Windows also installs /32 rows for the local address and
		// directed broadcast. Neither proves a usable work route.
		if p.Bits() == 32 && localEndpoint(a, p.Addr()) {
			return
		}
		p = p.Masked()
		for _, allowed := range rfc1918 {
			if p.Bits() >= allowed.Bits() && allowed.Contains(p.Addr()) {
				routes = append(routes, p)
				return
			}
		}
	}
	for _, raw := range a.RoutesCIDR {
		add(raw, false)
	}
	for _, raw := range a.IPv4Prefixes {
		add(raw, true)
	}
	slices.SortFunc(routes, netip.Prefix.Compare)
	return slices.Compact(routes)
}

func localEndpoint(a *openvpn.RawAdapterInfo, ip netip.Addr) bool {
	for _, raw := range a.IPv4Prefixes {
		p, err := netip.ParsePrefix(raw)
		if err == nil && (ip == p.Addr() || (p.Bits() < 31 && p.Contains(ip) && !p.Contains(ip.Next()))) {
			return true
		}
	}
	return false
}

func workResolvers(a *openvpn.RawAdapterInfo, adapters []openvpn.RawAdapterInfo, policies map[string][]string, routes []netip.Prefix) []netip.Addr {
	var resolvers []netip.Addr
	add := func(raw string, nrpt bool) {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || localEndpoint(a, ip) {
			return
		}
		best := -1
		for _, p := range routes {
			if !p.Contains(ip) {
				continue
			}
			if p.Bits() < 31 && (ip == p.Addr() || !p.Contains(ip.Next())) {
				return // Network or directed broadcast, even with a host route.
			}
			best = max(best, p.Bits())
		}
		if best < 0 || (nrpt && claimedElsewhere(ip, best, a.IfIndex, adapters)) {
			return
		}
		resolvers = append(resolvers, ip)
	}
	for _, raw := range a.DNSServers {
		add(raw, false)
	}
	// NRPT is machine-wide. A namespace alone does not tie a resolver
	// to this VPN. Ignore wildcards and conflicting adapter ownership.
	for domain, servers := range policies {
		domain = strings.Trim(strings.TrimSpace(domain), ".")
		if domain == "" || strings.ContainsAny(domain, "*?") {
			continue
		}
		for _, raw := range servers {
			add(raw, true)
		}
	}
	slices.SortFunc(resolvers, netip.Addr.Compare)
	return slices.Compact(resolvers)
}

func claimedElsewhere(ip netip.Addr, best int, index uint32, adapters []openvpn.RawAdapterInfo) bool {
	for _, other := range adapters {
		if !other.OperUp || other.IfIndex == index {
			continue
		}
		if slices.Contains(other.DNSServers, ip.String()) {
			return true
		}
		for _, set := range [][]string{other.RoutesCIDR, other.IPv4Prefixes} {
			for _, raw := range set {
				if p, err := netip.ParsePrefix(raw); err == nil && p.Bits() >= best && p.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}
