package configgen

import (
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"myvpn/internal/model"
)

// Exercise the real resolver with only local UDP stubs. The generated DNS
// rules are kept, but no tunnel, system proxy or external upstream is used.
func TestCorporateDNSLoopback(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	s.DirectRu, s.BlockForeignRuMirrors = true, true
	s.DomainStrategy = model.StrategyAsIs
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes(), OpenVPNState: &OpenVPNRuntimeState{
		AdapterUp: true, InterfaceName: "OpenVPN", DNSServers: []string{"192.0.2.9", "192.0.2.1"}, DNSSuffixes: []string{".corp.test"},
		DomainResolvers: map[string][]string{".int.example.ru": {"192.0.2.8", "192.0.2.4"}},
		ReservedDomains: []string{".gone.example.ru"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	socket := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	type hit struct{ host, tag string }
	hits := make(chan hit, 64)
	for i, server := range cfg.DNS.Servers {
		tag := server["tag"].(string)
		sock := socket()
		cfg.DNS.Servers[i] = map[string]any{"type": "udp", "tag": tag, "server": "127.0.0.1", "server_port": sock.LocalAddr().(*net.UDPAddr).Port}
		go func() {
			buf := make([]byte, 4096)
			for {
				n, peer, err := sock.ReadFromUDP(buf)
				if err != nil {
					return
				}
				var msg dnsmessage.Message
				if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
					continue
				}
				q := msg.Questions[0]
				name := q.Name.String()
				select {
				case hits <- hit{name, tag}:
				default:
					return
				}
				msg.Response = true
				msg.RecursionAvailable = true
				if tag == TagDNSOVPN {
					switch name {
					case "absent.corp.test.":
						msg.RCode = dnsmessage.RCodeNameError
					case "down.corp.test.":
						msg.RCode = dnsmessage.RCodeServerFailure
					case "timeout.corp.test.":
						continue
					}
				}
				if msg.RCode == dnsmessage.RCodeSuccess {
					msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
				}
				if wire, err := msg.Pack(); err == nil {
					_, _ = sock.WriteToUDP(wire, peer)
				}
			}
		}()
	}
	listener := socket()
	addr := listener.LocalAddr().(*net.UDPAddr)
	listener.Close()
	runLoopbackCore(t, map[string]any{
		"dns":      cfg.DNS,
		"inbounds": []any{map[string]any{"type": "direct", "tag": "probe", "network": "udp", "listen": "127.0.0.1", "listen_port": addr.Port}},
		"route":    map[string]any{"default_domain_resolver": map[string]string{"server": TagDNSDirect}, "rules": []any{map[string]string{"inbound": "probe", "action": "hijack-dns"}}},
	})
	c := socket()
	for i, tc := range []struct {
		name string
		code dnsmessage.RCode
		tags []string
	}{
		{"good.corp.test.", 0, []string{TagDNSOVPN}},
		{"portal.int.example.ru.", 0, []string{TagDNSOVPN + "-3"}},
		{"portal.gone.example.ru.", dnsmessage.RCodeRefused, nil},
		{"public.example.ru.", 0, []string{TagDNSRu}},
		{"corp.test.", 0, []string{TagDNSOVPN}},
		{"absent.corp.test.", dnsmessage.RCodeNameError, []string{TagDNSOVPN}},
		{"down.corp.test.", 0, []string{TagDNSOVPN, TagDNSOVPN + "-2"}},
		{"public.test.", 0, []string{TagDNSRemote}},
		{"intranet.", 0, []string{TagDNSOVPN}},
		{"timeout.corp.test.", 0, []string{TagDNSOVPN, TagDNSOVPN + "-2"}},
	} {
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(i + 1), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(tc.name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		data, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := c.WriteToUDP(data, addr); err != nil {
				t.Fatal(err)
			}
			wait := deadline
			if i == 0 {
				wait = time.Now().Add(200 * time.Millisecond)
			}
			c.SetReadDeadline(wait)
			n, _, err := c.ReadFromUDP(buf)
			if err != nil && i == 0 && time.Now().Before(deadline) {
				continue
			}
			if err != nil {
				t.Fatal(tc.name, err)
			}
			var answer dnsmessage.Message
			if err := answer.Unpack(buf[:n]); err != nil {
				t.Fatal(err)
			}
			if answer.ID != msg.ID {
				continue
			}
			if !answer.Response || answer.RCode != tc.code || (tc.code == 0 && len(answer.Answers) == 0) {
				t.Fatal(tc.name, answer.Header)
			}
			break
		}
		var got []string
		for len(hits) > 0 {
			if h := <-hits; h.host == tc.name {
				got = append(got, h.tag)
			}
		}
		if !slices.Equal(slices.Compact(got), tc.tags) {
			t.Fatalf("%s resolved via %v, want %v", tc.name, got, tc.tags)
		}
	}
}
