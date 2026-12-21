package killswitch

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"

	"myvpn/internal/model"
	"myvpn/internal/openvpn"
)

func workFixture() (model.AppSettings, openvpn.RawAdapterInfo) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	return s, openvpn.RawAdapterInfo{
		FriendlyName: "fixture", Description: "TAP-Windows Adapter V9 for OpenVPN Connect #2",
		OperUp: true, IfIndex: 18, LUID: 0x100000042,
		IPv4Prefixes: []string{"10.20.0.3/24"},
		RoutesCIDR:   []string{"10.20.0.0/24", "192.168.42.0/24", "172.16.1.7/32"},
		DNSServers:   []string{"10.20.0.5", "10.20.0.6"},
	}
}

func workRow(a openvpn.RawAdapterInfo) windows.MibIfRow2 {
	row := windows.MibIfRow2{
		InterfaceIndex: a.IfIndex, InterfaceLuid: a.LUID,
		OperStatus: windows.IfOperStatusUp, Type: virtualInterface,
	}
	copy(row.Alias[:], windows.StringToUTF16(a.FriendlyName))
	copy(row.Description[:], windows.StringToUTF16(a.Description))
	return row
}

func workHost(t *testing.T, s model.AppSettings, a openvpn.RawAdapterInfo) hostInfo {
	t.Helper()
	h := fakeHost()
	h.work = inspectWork(s, []openvpn.RawAdapterInfo{a}, nil, func(row *windows.MibIfRow2) error {
		*row = workRow(a)
		return nil
	})
	sd, err := windows.SecurityDescriptorFromString(dnsClientSDDL)
	if err != nil || sd.String() != dnsClientSDDL {
		t.Fatalf("Dnscache SID descriptor did not round-trip: %v", err)
	}
	h.dnsClient = sd
	return h
}

func TestWorkSelectionRequiresAnUnambiguousVerifiedAdapter(t *testing.T) {
	s, a := workFixture()
	b := a
	b.FriendlyName, b.Description, b.IfIndex, b.LUID = "second", "OpenVPN Data Channel Offload", 6, 662
	selectWork := func(adapters []openvpn.RawAdapterInfo, row windows.MibIfRow2, lookupErr error, want string) {
		t.Helper()
		w := inspectWork(s, adapters, nil, func(out *windows.MibIfRow2) error {
			*out = row
			return lookupErr
		})
		if w.info.State != want || w.info.IfLUID != 0 || len(w.routes)+len(w.dns) != 0 {
			t.Fatalf("wanted %q with no exceptions, got %+v", want, w)
		}
	}
	adapters := []openvpn.RawAdapterInfo{a, b}
	selectWork(adapters, workRow(a), nil, "unsupported")
	s.TunName = b.FriendlyName
	selectWork(adapters, workRow(a), nil, "unsupported")
	selectWork(nil, workRow(a), nil, "unknown")
	selectWork([]openvpn.RawAdapterInfo{}, workRow(a), nil, "waiting")
	s.OpenVPN.AdapterName = b.FriendlyName
	w := inspectWork(s, adapters, nil, func(out *windows.MibIfRow2) error {
		*out = workRow(b)
		return nil
	})
	if w.info.IfLUID != b.LUID || w.info.IfIndex != b.IfIndex || len(w.routes) == 0 {
		t.Fatal("configured alias should narrow a choice of verified drivers")
	}
	selectWork(adapters, workRow(a), nil, "unknown")
	selectWork(adapters, workRow(b), injected, "unknown")
	row := workRow(b)
	row.Type = windows.IF_TYPE_ETHERNET_CSMACD
	selectWork(adapters, row, nil, "unsupported")
	row = workRow(b)
	row.InterfaceAndOperStatusFlags = 1
	selectWork(adapters, row, nil, "unsupported")
	row = workRow(b)
	row.InterfaceLuid++
	selectWork(adapters, row, nil, "unknown")
	row = workRow(b)
	row.InterfaceIndex++
	selectWork(adapters, row, nil, "unknown")
	for _, desc := range []string{"TAP-Windows Adapter V9", "Wintun Userspace Tunnel", "Ethernet", "OpenVPN Data Channel Offload spoof"} {
		adapters[1].Description = desc
		selectWork(adapters, workRow(adapters[1]), nil, "unsupported")
	}
}

func TestWorkRoutesAndDNSRequireLocalEvidence(t *testing.T) {
	s, a := workFixture()
	s.OpenVPN.CustomCIDRs = []string{"192.168.99.1/32", "203.0.113.0/24"}
	a.RoutesCIDR = []string{
		"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/7", "172.16.0.0/11",
		"192.168.0.0/15", "203.0.113.0/24", "224.0.0.0/4", "255.255.255.255/32",
		"127.0.0.1/32", "169.254.1.2/32", "::ffff:10.0.0.0/104", "fd00::/8", "bad",
		"10.33.0.5/16", "172.16.1.7/32", "172.16.1.7/32", "192.168.42.0/24",
		"10.20.0.3/32", "10.20.0.255/32",
	}
	a.DNSServers = []string{"10.20.0.5", "10.20.0.5", "10.20.0.0", "10.20.0.3", "10.20.0.255", "10.21.0.10", "203.0.113.1", "fd00::53"}
	other := openvpn.RawAdapterInfo{IfIndex: 4, OperUp: true, IPv4Prefixes: []string{"192.168.42.129/25"}, DNSServers: []string{"10.20.0.8"}}
	w := inspectWork(s, []openvpn.RawAdapterInfo{a, other}, map[string][]string{
		".branch.test": {"172.16.1.7", "192.168.99.1", "10.20.0.5", "203.0.113.5"},
		".other.test":  {"192.168.42.150", "10.20.0.8"},
		".":            {"10.20.0.9"},
		"*":            {"10.20.0.10"},
	}, func(row *windows.MibIfRow2) error { *row = workRow(a); return nil })
	if len(w.routes) != 3 || !slices.Contains(w.routes, netip.MustParsePrefix("10.20.0.0/24")) ||
		!slices.Contains(w.routes, netip.MustParsePrefix("172.16.1.7/32")) ||
		!slices.Contains(w.routes, netip.MustParsePrefix("192.168.42.0/24")) {
		t.Fatalf("unexpected work networks %v", w.routes)
	}
	if !slices.Equal(w.dns, []netip.Addr{netip.MustParseAddr("10.20.0.5"), netip.MustParseAddr("172.16.1.7")}) {
		t.Fatalf("unexpected resolvers %v", w.dns)
	}
}

func TestWorkFlowsPinBothInterfacesAndExactDestinations(t *testing.T) {
	s, a := workFixture()
	s.PerApp.Mode = model.PerAppBlacklist
	s.PerApp.Targets = []model.AppTargetRule{{Enabled: true, Kind: "exe", Value: testApp}}
	h := workHost(t, s, a)
	r := rulesFor(t, s, h)
	f := flow{
		wf.FieldIPLocalInterface: a.LUID, wf.FieldIPNexthopInterface: a.LUID,
		wf.FieldIPRemoteAddress: netip.MustParseAddr("192.168.42.77"), wf.FieldIPRemotePort: uint16(443),
	}
	f.check(t, r, true)
	for _, field := range []wf.FieldID{wf.FieldIPLocalInterface, wf.FieldIPNexthopInterface} {
		g := maps.Clone(f)
		g[field] = uint64(88)
		g.check(t, r, false)
		g[wf.FieldALEAppID] = strings.ToLower(testApp)
		g.check(t, r, false)
		g[wf.FieldALEAppID] = strings.ToLower(testCore)
		g.check(t, r, false)
	}
	g := maps.Clone(f)
	g[wf.FieldIPRemoteAddress] = netip.MustParseAddr("192.168.1.1")
	g.check(t, r, true) // Unrelated LAN keeps its existing policy.
	s.DirectRu, s.BlockForeignRuMirrors = true, true
	r = rulesFor(t, s, h)
	f.check(t, r, true)
	for _, dst := range []string{"203.0.113.4", "192.168.1.1", "172.16.1.8", "2001:db8::53"} {
		g[wf.FieldIPRemoteAddress] = netip.MustParseAddr(dst)
		g.check(t, r, false)
	}
	s.OpenVPN.Enabled = false
	f.check(t, rulesFor(t, s, h), false)
}

func TestWorkDNSRequiresServiceTokenAndSystemImage(t *testing.T) {
	s, a := workFixture()
	h := workHost(t, s, a)
	r := rulesFor(t, s, h)
	for _, proto := range []wf.IPProto{wf.IPProtoTCP, wf.IPProtoUDP} {
		f := flow{
			wf.FieldIPLocalInterface: a.LUID, wf.FieldIPNexthopInterface: a.LUID,
			wf.FieldIPRemoteAddress: netip.MustParseAddr("10.20.0.5"), wf.FieldIPRemotePort: uint16(53),
			wf.FieldIPProtocol: proto, wf.FieldALEAppID: strings.ToLower(testSvc), wf.FieldALEUserID: h.dnsClient,
		}
		f.check(t, r, true)
		for field, bad := range map[wf.FieldID]any{
			wf.FieldIPLocalInterface: uint64(62), wf.FieldIPNexthopInterface: uint64(62),
			wf.FieldIPRemotePort: uint16(853), wf.FieldIPProtocol: wf.IPProtoICMPV6,
			wf.FieldALEAppID: `c:\apps\svchost.exe`, wf.FieldALEUserID: nil,
		} {
			g := maps.Clone(f)
			g[field] = bad
			g.check(t, r, false)
		}
		for _, ip := range []string{"10.20.0.4", "10.10.0.1", "203.0.113.53", "fd00::53"} {
			g := maps.Clone(f)
			g[wf.FieldIPRemoteAddress] = netip.MustParseAddr(ip)
			g.check(t, r, false)
		}
		g := maps.Clone(f)
		delete(g, wf.FieldALEUserID)
		g[wf.FieldALEAppID] = strings.ToLower(testCore)
		g.check(t, r, true)
		g[wf.FieldIPNexthopInterface] = uint64(88)
		g.check(t, r, false)
		for _, missing := range []string{"image", "SID"} {
			limited := h
			if missing == "image" {
				limited.serviceHost = ""
			} else {
				limited.dnsClient = nil
			}
			rules, info, err := policy(s, testCore, limited)
			if err != nil || info.State != "unknown" || info.DNS != 0 {
				t.Fatalf("failed to acknowledge missing %s: %+v %v", missing, info, err)
			}
			f.check(t, rules, false)
		}
	}
}

func TestWorkStatusTracksOnlyCommittedRules(t *testing.T) {
	var guard Guard
	session := &fakeSession{t: t}
	s, a := workFixture()
	arm := func() error { return guard.arm(s, testCore, workHost(t, s, a), session.open) }
	zero := model.OpenVPNGuardInfo{}
	session.fail = "commit"
	if arm() == nil || guard.OpenVPNStatus() != zero {
		t.Fatal("reported an uncommitted exception")
	}
	session = &fakeSession{t: t}
	want := model.OpenVPNGuardInfo{State: "ready", Routes: 3, DNS: 2, IfIndex: a.IfIndex, IfLUID: a.LUID}
	if err := arm(); err != nil || guard.OpenVPNStatus() != want {
		t.Fatalf("wrong committed policy: %+v, %v", guard.OpenVPNStatus(), err)
	}
	session.fail = "commit"
	a.DNSServers = nil
	if arm() == nil || guard.OpenVPNStatus() != want {
		t.Fatal("failed rearm changed the reported policy")
	}
	session.fail = ""
	want.State, want.DNS = "no_dns", 0
	if err := arm(); err != nil || guard.OpenVPNStatus() != want {
		t.Fatalf("stale DNS status: %+v, %v", guard.OpenVPNStatus(), err)
	}
	a.RoutesCIDR, a.IPv4Prefixes = []string{"10.20.0.3/32"}, []string{"10.20.0.3/32"}
	want.State, want.Routes = "no_routes", 0
	if err := arm(); err != nil || guard.OpenVPNStatus() != want {
		t.Fatalf("stale routes: %+v, %v", guard.OpenVPNStatus(), err)
	}
	if guard.Release() != nil || guard.OpenVPNStatus() != zero {
		t.Fatal("release retained status")
	}
}
