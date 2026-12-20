package openvpn

import (
	"slices"
	"testing"

	"myvpn/internal/model"
)

func TestDarwinNetstatAndScutilAndUtunOpenVPNDetection(t *testing.T) {
	sampleNetstat := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                10.99.0.1           UGScg               utun4
128.0/1            10.99.0.1           UGScg               utun4
default            192.168.1.1        UGScg                 en0
10.99.0.1           10.99.0.2           UH                  utun4
10.42/16           10.99.0.1           UGSc                utun4
172.28.64/24       10.99.0.1           UGSc                utun4
192.168.77         10.99.0.1           UGSc                utun4
`
	routesByIf := ParseDarwinNetstatRoutes(sampleNetstat)
	utun4Routes := routesByIf["utun4"]
	for _, expected := range []string{"0.0.0.0/1", "128.0.0.0/1", "10.42.0.0/16", "172.28.64.0/24", "192.168.77.0/24"} {
		if !slices.Contains(utun4Routes, expected) {
			t.Fatalf("маршрут BSD netstat %s не распознан в %v", expected, utun4Routes)
		}
	}

	sampleScutil := `DNS configuration

resolver #1
  nameserver[0] : 8.8.8.8
  if_index : 15 (utun3)

resolver #2
  domain   : office.example.org
  nameserver[0] : 10.99.0.1
  search domain[0] : corp.local
  if_index : 18 (utun4)

resolver #3
  domain   : local
  options  : mdns
`
	dns := ParseDarwinScutilDNS(sampleScutil, nil)["utun4"]

	settings := model.DefaultSettings()
	settings.OpenVPN.Enabled = true

	mockAdapters := []RawAdapterInfo{
		{
			// Системный utun0 macOS (iCloud / FindMy — без IPv4!)
			FriendlyName: "utun0",
			IfIndex:      10,
			OperUp:       true,
			PointToPoint: true,
			IPv4Prefixes: nil,
		},
		{
			// Наш собственный utun3 sing-box (172.20.0.1/30)
			FriendlyName: "utun3",
			IfIndex:      15,
			OperUp:       true,
			PointToPoint: true,
			IPv4Prefixes: []string{"172.20.0.1/30"},
			RoutesCIDR:   []string{"0.0.0.0/0"},
		},
		{
			// Корпоративный OpenVPN Connect на macOS (utun4)
			FriendlyName:    "utun4",
			IfIndex:         18,
			OperUp:          true,
			PointToPoint:    true,
			IPv4Prefixes:    []string{"10.99.0.2/32"},
			RoutesCIDR:      utun4Routes,
			DNSServers:      dns.Servers,
			DNSSuffixes:     dns.Suffixes,
			DomainResolvers: dns.DomainResolvers,
		},
	}

	st := AnalyzeAdapters(mockAdapters, settings)
	if !st.AdapterUp {
		t.Fatal("ожидалось обнаружение корпоративного OpenVPN на utun4")
	}
	if st.InterfaceName != "utun4" {
		t.Fatalf("ожидался utun4, выбран %s", st.InterfaceName)
	}
	if slices.Contains(st.RoutesCIDR, "0.0.0.0/1") || slices.Contains(st.RoutesCIDR, "128.0.0.0/1") {
		t.Fatalf("def1 маршруты (0/1, 128.0/1) обязаны отсекаться: %v", st.RoutesCIDR)
	}
	for _, wantCIDR := range []string{"10.42.0.0/16", "172.28.64.0/24", "192.168.77.0/24", "10.99.0.1/32"} {
		if !slices.Contains(st.RoutesCIDR, wantCIDR) {
			t.Errorf("не найдена рабочая подсеть %s в %v", wantCIDR, st.RoutesCIDR)
		}
	}
	for _, wantDomain := range []string{".office.example.org", ".corp.local"} {
		if !slices.Contains(st.DNSSuffixes, wantDomain) {
			t.Errorf("не найден рабочий DNS-суффикс %s в %v", wantDomain, st.DNSSuffixes)
		}
	}
}
