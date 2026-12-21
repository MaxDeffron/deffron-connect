package killswitch

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tailscale/wf"

	"myvpn/internal/model"
)

// IF_TYPE_PROP_VIRTUAL. Work interfaces require additional identity checks.
const virtualInterface uint32 = 53

// Filters within our sublayer run in descending weight order. Permits are
// soft so they cannot defeat another firewall's block.
const (
	defaultBlock  = 10
	directPermit  = 20
	dnsBlock      = 30
	corePermit    = 40
	workFallback  = 50
	workPermit    = 60
	workDNSBlock  = 70
	workDNSPermit = 80
	systemPermit  = 90
)

type family struct {
	layer                  wf.LayerID
	tun                    netip.Addr
	lan                    []string
	clientPort, serverPort uint16
	dhcpDest               []string
}

// Keep the two exact local addresses in sync with configgen.BuildStruct.
// The tunnel peer and the fake DNS ranges are never source exceptions.
var families = []family{
	{wf.LayerALEAuthConnectV4, netip.MustParseAddr("172.20.0.1"),
		[]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"},
		68, 67, []string{"255.255.255.255/32"}},
	{wf.LayerALEAuthConnectV6, netip.MustParseAddr("fdfe:dcba:9875::1"),
		[]string{"fd00::/8", "fe80::/10"}, // fc00::/18 is reserved for FakeDNS.
		546, 547, []string{"ff02::1:2/128", "ff05::1:3/128", "fe80::/10"}},
}

func eq(field wf.FieldID, value any) *wf.Match {
	return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
}

type addRule func(string, uint64, wf.Action, ...*wf.Match)

func policy(s model.AppSettings, core string, h hostInfo) ([]*wf.Rule, model.OpenVPNGuardInfo, error) {
	var work model.OpenVPNGuardInfo
	if s.DryRunMode || (s.Mode != model.ModeTUN && s.Mode != model.ModeTUNAndProxy) {
		return nil, work, errors.New("kill switch requires a live TUN session")
	}
	if !strings.EqualFold(filepath.Base(core), "sing-box.exe") {
		return nil, work, errors.New("unexpected VPN core executable")
	}
	coreID, err := executable(core, h.resolve)
	if err != nil {
		return nil, work, fmt.Errorf("resolve VPN core application ID: %w", err)
	}
	serviceID, err := executable(h.serviceHost, h.resolve)
	if err != nil {
		serviceID = ""
	}
	direct := directApps(s, h)
	lan := s.BypassLAN && s.PerApp.Mode != model.PerAppWhitelist && !hasOverrides(s)

	var rules []*wf.Rule
	for _, f := range families {
		add := func(label string, weight uint64, action wf.Action, conditions ...*wf.Match) {
			rules = append(rules, &wf.Rule{
				Name: name + " / " + label, Layer: f.layer, Weight: weight,
				Action: action, HardAction: action == wf.ActionBlock, Conditions: conditions,
			})
		}
		add("core", corePermit, wf.ActionPermit, eq(wf.FieldALEAppID, coreID))
		add("loopback", systemPermit, wf.ActionPermit, &wf.Match{
			Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback,
		})
		add("TUN", systemPermit, wf.ActionPermit,
			eq(wf.FieldIPLocalAddress, f.tun), eq(wf.FieldInterfaceType, virtualInterface))
		// Initial acquisition uses broadcast/multicast. Only the Windows
		// service host may use the DHCP exception for off-link renewal.
		dhcp := func(match *wf.Match) {
			add("DHCP", systemPermit, wf.ActionPermit, eq(wf.FieldIPProtocol, wf.IPProtoUDP),
				eq(wf.FieldIPLocalPort, f.clientPort), eq(wf.FieldIPRemotePort, f.serverPort), match)
		}
		for _, dest := range f.dhcpDest {
			dhcp(eq(wf.FieldIPRemoteAddress, netip.MustParsePrefix(dest)))
		}
		if serviceID != "" {
			dhcp(eq(wf.FieldALEAppID, serviceID))
		}
		if f.tun.Is6() {
			// In WFP, local and remote ports carry the ICMP type and code.
			for _, dest := range []string{"ff02::/16", "fe80::/10"} {
				for _, typ := range []uint16{133, 135, 136} {
					add("IPv6 neighbor discovery", systemPermit, wf.ActionPermit,
						eq(wf.FieldIPProtocol, wf.IPProtoICMPV6),
						eq(wf.FieldIPLocalPort, typ), eq(wf.FieldIPRemotePort, uint16(0)),
						eq(wf.FieldIPRemoteAddress, netip.MustParsePrefix(dest)))
				}
			}
		}

		for _, port := range []uint16{53, 853} {
			add("off-tunnel DNS", dnsBlock, wf.ActionBlock, eq(wf.FieldIPRemotePort, port))
		}
		if lan {
			for _, cidr := range f.lan {
				add("LAN", directPermit, wf.ActionPermit, eq(wf.FieldIPRemoteAddress, netip.MustParsePrefix(cidr)))
			}
		}
		for _, app := range direct {
			add("direct app", directPermit, wf.ActionPermit, eq(wf.FieldALEAppID, app))
		}
		if s.OpenVPN.Enabled && f.tun.Is4() {
			work = addWorkRules(add, h, coreID, serviceID)
		}
		add("block fallback", defaultBlock, wf.ActionBlock)
	}
	return rules, work, nil
}

func addWorkRules(add addRule, h hostInfo, coreID, serviceID string) model.OpenVPNGuardInfo {
	w := h.work
	info := w.info
	if info.State == "" {
		info.State = "unknown"
	}
	if info.IfLUID == 0 || info.IfIndex == 0 || len(w.routes) == 0 {
		return info
	}
	local := eq(wf.FieldIPLocalInterface, info.IfLUID)
	nextHop := eq(wf.FieldIPNexthopInterface, info.IfLUID)
	for _, route := range w.routes {
		dst := eq(wf.FieldIPRemoteAddress, route)
		// A stale route must not fall through to the home LAN, a direct
		// app, or the core's general permit if the work adapter vanishes.
		add("OpenVPN scoped route", workPermit, wf.ActionPermit, local, nextHop, dst)
		add("OpenVPN route fallback", workFallback, wf.ActionBlock, dst)
	}
	info.Routes = len(w.routes)
	for _, port := range []uint16{53, 853} {
		add("OpenVPN DNS fallback", workDNSBlock, wf.ActionBlock, local, eq(wf.FieldIPRemotePort, port))
	}
	// Preserve split DNS inside the core. A separate exception allows
	// the system DNS client to use the same approved endpoints. Never
	// degrade to a svchost-only or interface-only DNS rule.
	for _, ip := range w.dns {
		for _, proto := range []wf.IPProto{wf.IPProtoUDP, wf.IPProtoTCP} {
			dst := eq(wf.FieldIPRemoteAddress, ip)
			protocol := eq(wf.FieldIPProtocol, proto)
			port := eq(wf.FieldIPRemotePort, uint16(53))
			add("OpenVPN core DNS", workDNSPermit, wf.ActionPermit,
				local, nextHop, dst, protocol, port, eq(wf.FieldALEAppID, coreID))
			if serviceID != "" && h.dnsClient != nil {
				add("OpenVPN system DNS", workDNSPermit, wf.ActionPermit,
					local, nextHop, dst, protocol, port, eq(wf.FieldALEAppID, serviceID), eq(wf.FieldALEUserID, h.dnsClient))
			}
		}
	}
	if len(w.dns) != 0 {
		if serviceID == "" || h.dnsClient == nil {
			info.State = "unknown"
		} else {
			info.State, info.DNS = "ready", len(w.dns)
		}
	}
	return info
}

// ALE cannot enforce the domain rules which precede app exclusions in the
// core. Never try to reconstruct them from CDN addresses or reverse DNS.
func hasOverrides(s model.AppSettings) bool {
	return (s.DirectRu && s.BlockForeignRuMirrors) || slices.ContainsFunc(s.CustomRules, func(r model.CustomRule) bool {
		return r.Enabled && r.Outbound != "direct"
	})
}

func directApps(s model.AppSettings, h hostInfo) []string {
	var ids []string
	add := func(path string) {
		if id, err := executable(path, h.resolve); err == nil && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if s.OpenVPN.Enabled {
		for _, path := range h.openVPNPaths {
			add(path)
		}
	}
	if s.PerApp.Mode == model.PerAppBlacklist && !hasOverrides(s) {
		for _, target := range s.PerApp.Targets {
			if target.Enabled && target.Kind == "exe" {
				add(target.Value)
			}
		}
	}
	return ids
}
