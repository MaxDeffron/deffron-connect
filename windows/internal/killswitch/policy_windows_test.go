package killswitch

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// Interpret the subset of WFP predicates generated here. Missing matches
// do not count as a block, so dropping the fallback is a test failure.
type flow map[wf.FieldID]any

func (f flow) check(t *testing.T, rules []*wf.Rule, allow bool) {
	t.Helper()
	layer := wf.LayerALEAuthConnectV4
	if f[wf.FieldIPRemoteAddress].(netip.Addr).Is6() {
		layer = wf.LayerALEAuthConnectV6
	}
	var best *wf.Rule
next:
	for _, r := range rules {
		if r.Layer != layer {
			continue
		}
		for _, cond := range r.Conditions {
			value := f[cond.Field]
			switch expected := cond.Value.(type) {
			case netip.Prefix:
				if cond.Op != wf.MatchTypeEqual || !expected.Contains(value.(netip.Addr)) {
					continue next
				}
			case wf.ConditionFlag:
				flags, _ := value.(wf.ConditionFlag)
				if cond.Op != wf.MatchTypeFlagsAllSet || flags&expected != expected {
					continue next
				}
			default:
				if cond.Op != wf.MatchTypeEqual || value != cond.Value {
					continue next
				}
			}
		}
		if best == nil || best.Weight < r.Weight {
			best = r
		}
		if best.Weight == r.Weight && best.Action != r.Action {
			t.Fatal("ambiguous rule priority")
		}
	}
	if best == nil || (best.Action == wf.ActionPermit) != allow {
		t.Fatalf("allow=%v expected for %v, matched %+v", allow, f, best)
	}
}

func rulesFor(t *testing.T, s model.AppSettings, h hostInfo) []*wf.Rule {
	t.Helper()
	r, _, err := policy(s, testCore, h)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTunnelAndDNS(t *testing.T) {
	s := model.DefaultSettings()
	s.Mode = model.ModeTUNAndProxy
	s.PerApp.Mode = model.PerAppBlacklist
	s.PerApp.Targets = []model.AppTargetRule{{Enabled: true, Kind: "exe", Value: testApp}}
	cfg, err := configgen.BuildStruct(configgen.BuildInput{Settings: s, Nodes: []model.Node{{
		Tag: "fixture", Protocol: model.ProtoVLESS, Server: "192.0.2.2", Port: 443, UUID: "00000000-0000-4000-8000-000000000000",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	r := rulesFor(t, s, fakeHost())
	for _, tc := range []struct{ public, lan, tun, peer string }{
		{"203.0.113.8", "192.168.1.1", "172.20.0.1", "172.20.0.2"},
		{"2001:db8::7", "fd12::1", "fdfe:dcba:9875::1", "fdfe:dcba:9875::2"},
	} {
		if !slices.ContainsFunc(cfg.Inbounds[0].Address, func(prefix string) bool { return netip.MustParsePrefix(prefix).Addr() == netip.MustParseAddr(tc.tun) }) {
			t.Fatal("guard disagrees with generated TUN addresses")
		}
		physical := netip.MustParseAddr(tc.lan)
		tun := netip.MustParseAddr(tc.tun)
		f := flow{wf.FieldIPLocalAddress: physical, wf.FieldIPRemoteAddress: netip.MustParseAddr(tc.public), wf.FieldIPRemotePort: uint16(443)}
		f.check(t, r, false)
		f[wf.FieldALEAppID] = `c:\untrusted\sing-box.exe`
		f.check(t, r, false)
		f[wf.FieldIPLocalAddress] = netip.MustParseAddr(tc.peer)
		f.check(t, r, false)
		f[wf.FieldIPLocalAddress] = tun
		f[wf.FieldInterfaceType] = uint32(windows.IF_TYPE_ETHERNET_CSMACD)
		f.check(t, r, false)
		f[wf.FieldInterfaceType] = uint32(53)
		f.check(t, r, true)
		f[wf.FieldIPLocalAddress] = physical
		f[wf.FieldFlags] = wf.ConditionFlagIsLoopback | wf.ConditionFlagIsReauthorize
		f.check(t, r, true)
		delete(f, wf.FieldFlags)
		f[wf.FieldALEAppID] = strings.ToLower(testApp)
		f.check(t, r, true)
		for _, port := range []uint16{53, 853} {
			for _, proto := range []wf.IPProto{wf.IPProtoUDP, wf.IPProtoTCP} {
				f[wf.FieldIPProtocol] = proto
				f[wf.FieldIPRemotePort] = port
				f[wf.FieldIPRemoteAddress] = netip.MustParseAddr(tc.public)
				f[wf.FieldALEAppID] = strings.ToLower(testApp)
				f.check(t, r, false)
				f[wf.FieldIPRemoteAddress] = physical
				f.check(t, r, false)
				f[wf.FieldALEAppID] = strings.ToLower(testCore)
				f.check(t, r, true)
				delete(f, wf.FieldALEAppID)
				f[wf.FieldIPLocalAddress] = tun
				f.check(t, r, true)
				f[wf.FieldIPLocalAddress] = physical
			}
		}
		f[wf.FieldIPRemotePort] = uint16(443)
		f.check(t, r, true)
		noLAN := s
		noLAN.BypassLAN = false
		f.check(t, rulesFor(t, noLAN, fakeHost()), false)
	}
	flow{wf.FieldIPRemoteAddress: netip.MustParseAddr("fc00::42")}.check(t, r, false)
}

func TestScopedDHCPAndIPv6Discovery(t *testing.T) {
	s := model.DefaultSettings()
	s.BypassLAN = false
	r := rulesFor(t, s, fakeHost())
	for _, tc := range []struct {
		dest, public  string
		local, remote uint16
	}{
		{"255.255.255.255", "203.0.113.1", 68, 67},
		{"ff02::1:2", "2001:db8::1", 546, 547},
	} {
		f := flow{wf.FieldIPRemoteAddress: netip.MustParseAddr(tc.dest), wf.FieldIPProtocol: wf.IPProtoUDP, wf.FieldIPLocalPort: tc.local, wf.FieldIPRemotePort: tc.remote}
		f.check(t, r, true)
		f[wf.FieldIPRemoteAddress] = netip.MustParseAddr(tc.public)
		f.check(t, r, false)
		f[wf.FieldALEAppID] = strings.ToLower(testSvc)
		f.check(t, r, true)
		f[wf.FieldIPProtocol] = wf.IPProtoTCP
		f.check(t, r, false)
		f[wf.FieldIPProtocol] = wf.IPProtoUDP
		f[wf.FieldIPRemotePort] = uint16(53)
		f.check(t, r, false)
	}
	f := flow{wf.FieldIPProtocol: wf.IPProtoICMPV6, wf.FieldIPRemoteAddress: netip.MustParseAddr("ff02::2"), wf.FieldIPLocalPort: uint16(133), wf.FieldIPRemotePort: uint16(0)}
	f.check(t, r, true)
	f[wf.FieldIPLocalPort] = uint16(128)
	f.check(t, r, false)
}

func TestExplicitDirectExceptionsOnly(t *testing.T) {
	s := model.DefaultSettings()
	s.PerApp.Mode = model.PerAppBlacklist
	s.PerApp.Targets = []model.AppTargetRule{
		{Enabled: true, Kind: "exe", Value: testApp},
		{Enabled: true, Kind: "exe", Value: strings.ToUpper(testApp)},
		{Enabled: true, Kind: "exe", Value: `C:\missing\App.exe`},
		{Enabled: true, Kind: "folder", Value: `C:\Other\folder.exe`},
		{Enabled: false, Kind: "exe", Value: `C:\Other\App.exe`},
	}
	for _, invalid := range []string{"Discord.exe", `C:relative.exe`, `C:\..\thing.exe`, `C:\folder.\thing.exe`, `\\server\share\App.exe`, `\\?\C:\App.exe`, `C:\a:thing.exe`, `C:\*.exe`, `C:\A.dll`, "C:\\bad\x00.exe"} {
		s.PerApp.Targets = append(s.PerApp.Targets, model.AppTargetRule{Enabled: true, Kind: "exe", Value: invalid})
	}
	h := fakeHost()
	if got := directApps(s, h); !slices.Equal(got, []string{strings.ToLower(testApp)}) {
		t.Fatalf("unsafe exceptions %v", got)
	}
	for _, mode := range []model.PerAppMode{model.PerAppWhitelist, model.PerAppGlobal} {
		q := s
		q.PerApp.Mode = mode
		if len(directApps(q, h)) != 0 {
			t.Fatal("broad process exception")
		}
	}
	s.CustomRules = []model.CustomRule{{Enabled: true, Outbound: "direct"}, {Enabled: false, Outbound: "proxy"}}
	if len(directApps(s, h)) != 1 {
		t.Fatal("non-conflicting direct app was dropped")
	}
	for _, out := range []string{"block", "proxy"} {
		s.CustomRules[0].Outbound = out
		if len(directApps(s, h)) != 0 {
			t.Fatal("explicit rule bypassed")
		}
		flow{wf.FieldIPRemoteAddress: netip.MustParseAddr("10.0.0.4")}.check(t, rulesFor(t, s, h), false)
	}
	s.CustomRules = nil
	s.DirectRu, s.BlockForeignRuMirrors = true, true
	if len(directApps(s, h)) != 0 {
		t.Fatal("regional safety rules bypassed")
	}
}

func TestOpenVPNIdentityAndLUID(t *testing.T) {
	const driver = "OpenVPN Data Channel Offload"
	const tap = "TAP-Windows Adapter V9 for OpenVPN Connect"
	row := windows.MibIfRow2{InterfaceLuid: 1234, Type: 53, OperStatus: windows.IfOperStatusUp}
	copy(row.Alias[:], windows.StringToUTF16(driver))
	for desc, want := range map[string]bool{
		driver: true, driver + " #2": true, driver + " spoof": false,
		tap: true, tap + " #3": true, tap + " #0": false, tap + " old": false,
		"Wintun Userspace Tunnel": false, "TAP-Windows Adapter V9": false, "Ethernet": false,
	} {
		copy(row.Description[:], windows.StringToUTF16(desc))
		if isOpenVPN(&row, "") != want {
			t.Fatalf("wrong decision for %q", desc)
		}
	}
	copy(row.Description[:], windows.StringToUTF16(driver))
	if isOpenVPN(&row, "different") {
		t.Fatal("ignored configured adapter")
	}
	row.InterfaceAndOperStatusFlags = 1
	if isOpenVPN(&row, "") {
		t.Fatal("accepted hardware")
	}
	row.InterfaceAndOperStatusFlags = 0
	row.OperStatus = windows.IfOperStatusDown
	if isOpenVPN(&row, "") {
		t.Fatal("accepted disconnected adapter")
	}

	h := fakeHost()
	h.openVPNPaths = openVPNPaths(`C:\Program Files`)
	s := model.DefaultSettings()
	f := flow{wf.FieldIPLocalInterface: uint64(1234), wf.FieldIPRemoteAddress: netip.MustParseAddr("203.0.113.4")}
	f.check(t, rulesFor(t, s, h), false)
	s.OpenVPN.Enabled = true
	r := rulesFor(t, s, h)
	f.check(t, r, false)
	f[wf.FieldIPRemotePort] = uint16(53)
	f.check(t, r, false)
	f[wf.FieldIPRemotePort] = uint16(443)
	f[wf.FieldIPLocalInterface] = uint64(4321)
	f.check(t, r, false)
	f[wf.FieldALEAppID] = `c:\users\fake\openvpn.exe`
	f.check(t, r, false)
	f[wf.FieldALEAppID] = `c:\program files\openvpn\bin\openvpn.exe`
	f.check(t, r, true)
	f.check(t, rulesFor(t, s, fakeHost()), false)
}

// A background update process has the same outbound policy as any other
// client. Never grant it a blanket direct route or override another filter.
func TestBackgroundUpdatesAndThirdPartyFirewall(t *testing.T) {
	for _, mode := range []model.TunnelMode{model.ModeTUN, model.ModeTUNAndProxy} {
		s := model.DefaultSettings()
		s.Mode = mode
		rules := rulesFor(t, s, fakeHost())
		for _, r := range rules {
			if r.Action == wf.ActionPermit && r.HardAction || r.Persistent || r.BootTime {
				t.Fatalf("unexpected filter: %s", r.Name)
			}
		}
		for _, tc := range []struct{ local, tun, remote string }{
			{"192.168.1.5", "172.20.0.1", "203.0.113.80"},
			{"fd00::5", "fdfe:dcba:9875::1", "2001:db8::80"},
		} {
			for _, app := range []string{`c:\fixtures\security-updater.exe`, `c:\fixtures\browser.exe`} {
				f := flow{wf.FieldALEAppID: app, wf.FieldIPRemoteAddress: netip.MustParseAddr(tc.remote), wf.FieldIPRemotePort: uint16(443), wf.FieldIPProtocol: wf.IPProtoTCP}
				f[wf.FieldIPLocalAddress] = netip.MustParseAddr(tc.tun)
				f[wf.FieldInterfaceType] = virtualInterface
				f.check(t, rules, true)
				f[wf.FieldIPLocalAddress] = netip.MustParseAddr(tc.local)
				f[wf.FieldInterfaceType] = uint32(windows.IF_TYPE_ETHERNET_CSMACD)
				f.check(t, rules, false)
			}
		}
	}
}
