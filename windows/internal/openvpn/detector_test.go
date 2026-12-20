package openvpn

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestAnalyzeAdaptersIgnoresOwnTunAndFiltersDef1Routes(t *testing.T) {
	settings := model.DefaultSettings()
	settings.OpenVPN.Enabled = true
	settings.OpenVPN.AdapterName = "office"

	mockAdapters := []RawAdapterInfo{
		{
			FriendlyName: "myvpn-tun",
			Description:  "Wintun Userspace Tunnel",
			IfIndex:      12,
			OperUp:       true,
			IPv4Prefixes: []string{"172.20.0.1/30"},
			RoutesCIDR:   []string{"0.0.0.0/0"},
		},
		{
			FriendlyName: "tun0",
			Description:  "Wintun Userspace Tunnel",
			IfIndex:      14,
			OperUp:       true,
			IPv4Prefixes: []string{"172.19.0.1/28"},
			RoutesCIDR:   []string{"0.0.0.0/0"},
		},
		{
			// Профиль OpenVPN 2.6 с нестандартным именем файла office.ovpn на драйвере Wintun + redirect-gateway def1
			FriendlyName: "office",
			Description:  "Wintun Userspace Tunnel",
			IfIndex:      22,
			OperUp:       true,
			IPv4Prefixes: []string{"10.99.0.2/24"},
			RoutesCIDR:   []string{"0.0.0.0/1", "128.0.0.0/1", "10.42.0.0/16", "224.0.0.0/4", "255.255.255.255/32"},
			DNSServers:   []string{"10.99.0.1"},
			DNSSuffixes:  []string{"corp.company.local"},
		},
	}

	st := AnalyzeAdapters(mockAdapters, []string{".intranet.local"}, nil, settings)
	if !st.AdapterUp {
		t.Fatal("ожидалось обнаружение активного адаптера OpenVPN")
	}
	if st.InterfaceName != "office" {
		t.Fatalf("выбран неверный интерфейс: %s", st.InterfaceName)
	}

	// Убеждаемся, что def1 (0.0.0.0/1 и 128.0.0.0/1) НЕ попали в исключения, а рабочие подсети попали!
	if slices.Contains(st.RoutesCIDR, "0.0.0.0/1") || slices.Contains(st.RoutesCIDR, "128.0.0.0/1") {
		t.Fatalf("маршруты def1 не должны попадать в исключения TUN: %v", st.RoutesCIDR)
	}
	for _, want := range []string{"10.99.0.0/24", "10.42.0.0/16", "10.99.0.1/32"} {
		if !slices.Contains(st.RoutesCIDR, want) {
			t.Errorf("ожидалась корпоративная подсеть %s в %v", want, st.RoutesCIDR)
		}
	}
	for _, wantSfx := range []string{".corp.company.local", ".intranet.local"} {
		if !slices.Contains(st.DNSSuffixes, wantSfx) {
			t.Errorf("ожидался корпоративный суффикс %s в %v", wantSfx, st.DNSSuffixes)
		}
	}
}

func TestGenericWintunNeedsExplicitSelection(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	adapters := []RawAdapterInfo{{FriendlyName: "Other", Description: "Wintun Userspace Tunnel", OperUp: true, IPv4Prefixes: []string{"10.0.2.2/24"}}}
	if AnalyzeAdapters(adapters, nil, nil, s).AdapterUp {
		t.Fatal("generic Wintun chosen as OpenVPN")
	}
	adapters = append(adapters, RawAdapterInfo{FriendlyName: "office", Description: "OpenVPN Data Channel Offload", OperUp: true, IPv4Prefixes: []string{"10.2.0.2/24"}, DNSServers: []string{"10.2.0.9", "10.2.0.1"}})
	st := AnalyzeAdapters(adapters, nil, []string{"10.2.0.9"}, s)
	if st.InterfaceName != "office" || !slices.Equal(st.DNSServers, []string{"10.2.0.9", "10.2.0.1"}) {
		t.Fatal(st)
	}
	s.OpenVPN.AdapterName = "Other"
	if AnalyzeAdapters(adapters, nil, nil, s).InterfaceName != "Other" {
		t.Fatal("explicit override ignored")
	}
}

func TestOpenVPNIdentityAndAmbiguity(t *testing.T) {
	const dco = "OpenVPN Data Channel Offload"
	const tap = "TAP-Windows Adapter V9 for OpenVPN Connect"
	s := model.DefaultSettings()
	office := RawAdapterInfo{
		FriendlyName: "Office", Description: tap + " #2",
		OperUp: true, IfIndex: 20, LUID: 12345678901, IPv4Prefixes: []string{"10.1.2.4/24"},
	}
	other := RawAdapterInfo{
		FriendlyName: "Second profile", Description: dco,
		OperUp: true, IfIndex: 21, LUID: 23456789012, IPv4Prefixes: []string{"10.1.3.4/24"},
	}
	generic := RawAdapterInfo{
		FriendlyName: "OpenVPN", Description: "Wintun Userspace Tunnel",
		OperUp: true, IfIndex: 22, IPv4Prefixes: []string{"10.1.4.4/24"},
	}
	for _, adapters := range [][]RawAdapterInfo{{generic, office}, {office, generic}} {
		got := AnalyzeSnapshot(adapters, nil, s)
		if !got.AdapterUp || got.Driver != "tap" || got.InterfaceIndex != office.IfIndex ||
			got.InterfaceLUID != office.LUID || got.InterfaceName != office.FriendlyName {
			t.Fatalf("wrong TAP selection: %+v", got)
		}
	}
	for _, desc := range []string{dco, tap + " #3"} {
		other.Description = desc
		both := []RawAdapterInfo{office, other}
		if a, status := SelectAdapterStatus(both, s); a != nil || status != "ambiguous" {
			t.Fatalf("two live OpenVPN adapters must require a choice: %v %s", a, status)
		}
		if got := AnalyzeSnapshot(both, nil, s); got.AdapterUp || got.Driver != "other" {
			t.Fatalf("ambiguous interface reported as active: %+v", got)
		}
		s.OpenVPN.AdapterName = " second PROFILE "
		if got := AnalyzeSnapshot(both, nil, s); got.InterfaceLUID != other.LUID || got.Driver != DriverKind(desc) {
			t.Fatalf("explicit adapter ignored: %+v", got)
		}
		s.OpenVPN.AdapterName = ""
	}
	for _, desc := range []string{dco + " #0", dco + " #02", dco + " cloned", tap + " #2x",
		"OpenVPN", "TAP-Windows Adapter V9", "Wintun Userspace Tunnel", "Ethernet", ""} {
		generic.Description = desc
		if DriverKind(desc) != "other" {
			t.Fatalf("trusted ambiguous driver description: %q", desc)
		}
		if got := AnalyzeSnapshot([]RawAdapterInfo{generic}, nil, s); got.AdapterUp || got.Driver != "other" {
			t.Fatalf("trusted an alias: %q %+v", desc, got)
		}
	}
}

func TestOpenVPNRejectsOwnAndUnusableInterfaces(t *testing.T) {
	s := model.DefaultSettings()
	s.TunName = "Local TUN"
	a := RawAdapterInfo{
		FriendlyName: "Office", Description: "OpenVPN Data Channel Offload #2",
		OperUp: true, IPv4Prefixes: []string{"10.2.0.2/24"},
	}
	for _, name := range []string{"Hiddify", "Hiddify Tunnel", "tun0", "local tun", "myvpn-tun", "deffron-tun"} {
		a.FriendlyName = name
		s.OpenVPN.AdapterName = name
		if SelectAdapter([]RawAdapterInfo{a}, s) != nil {
			t.Errorf("accepted excluded interface %q", name)
		}
	}
	a.FriendlyName = "Office"
	s.OpenVPN.AdapterName = ""
	for _, ip := range []string{"", "bad", "0.0.0.0/0", "127.0.0.1/8", "169.254.0.1/16", "224.0.0.1/4", "172.19.0.1/28", "172.20.0.1/30"} {
		a.IPv4Prefixes = []string{ip}
		if SelectAdapter([]RawAdapterInfo{a}, s) != nil {
			t.Errorf("accepted invalid client address %q", ip)
		}
	}
	a.OperUp, a.IPv4Prefixes = false, []string{"10.1.2.3/32"}
	if SelectAdapter([]RawAdapterInfo{a}, s) != nil {
		t.Fatal("accepted disconnected adapter")
	}
}
