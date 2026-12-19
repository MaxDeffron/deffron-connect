package openvpn

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestAnalyzeAdaptersIgnoresOwnTunAndFiltersDef1Routes(t *testing.T) {
	settings := model.DefaultSettings()
	settings.OpenVPN.Enabled = true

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
