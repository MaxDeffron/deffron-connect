package configgen

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"myvpn/internal/model"
)

func corporateSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

type resolverHit struct{ host, tag string }

func stubCorporateResolvers(t *testing.T, cfg *SingConfig) <-chan resolverHit {
	t.Helper()
	hits := make(chan resolverHit, 64)
	for i, server := range cfg.DNS.Servers {
		tag := server["tag"].(string)
		sock := corporateSocket(t)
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
				case hits <- resolverHit{name, tag}:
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
				if tag == TagDNSOVPN+"-3" && name == "absent.int.example.ru." {
					msg.RCode = dnsmessage.RCodeNameError
				}
				if msg.RCode == dnsmessage.RCodeSuccess && q.Type == dnsmessage.TypeA {
					msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
				}
				if wire, err := msg.Pack(); err == nil {
					_, _ = sock.WriteToUDP(wire, peer)
				}
			}
		}()
	}
	return hits
}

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
	hits := stubCorporateResolvers(t, cfg)
	listener := corporateSocket(t)
	addr := listener.LocalAddr().(*net.UDPAddr)
	listener.Close()
	runLoopbackCore(t, map[string]any{
		"dns":      cfg.DNS,
		"inbounds": []any{map[string]any{"type": "direct", "tag": "probe", "network": "udp", "listen": "127.0.0.1", "listen_port": addr.Port}},
		"route":    map[string]any{"default_domain_resolver": map[string]string{"server": TagDNSDirect}, "rules": []any{map[string]string{"inbound": "probe", "action": "hijack-dns"}}},
	})
	c := corporateSocket(t)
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
		got = slices.Compact(got)
		if !slices.Equal(got, tc.tags) {
			t.Fatalf("%s resolved via %v, want %v", tc.name, got, tc.tags)
		}
	}
}

// Preserve the generated mixed-in route order and default_domain_resolver.
// All upstreams are UDP stubs and every positive answer points to loopback.
func TestCorporateDNSMixedConnect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "loopback-target")
	}))
	defer target.Close()
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := proxy.Addr().String()
	s := model.DefaultSettings()
	s.Mode, s.MixedPort = model.ModeSystemProxy, uint16(proxy.Addr().(*net.TCPAddr).Port)
	proxy.Close()
	s.OpenVPN.Enabled, s.DirectRu = true, true
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes(), OpenVPNState: &OpenVPNRuntimeState{
		AdapterUp: true, InterfaceName: "Work", DNSServers: []string{"192.0.2.1", "192.0.2.2"}, DNSSuffixes: []string{".corp.test"},
		DomainResolvers: map[string][]string{".int.example.ru": {"192.0.2.3"}},
		ReservedDomains: []string{".gone.corp.test"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Type != "mixed" || cfg.Inbounds[0].Listen != "127.0.0.1" || cfg.Inbounds[0].SetSystemProxy {
		t.Fatal("not an isolated loopback proxy")
	}
	cfg.Log, cfg.Experimental, cfg.Endpoints = &LogConfig{Disabled: true}, nil, nil
	cfg.Outbounds = nil
	for _, tag := range []string{TagDirect, TagProxySelect, TagDirectOVPN} {
		cfg.Outbounds = append(cfg.Outbounds, map[string]any{"type": "direct", "tag": tag})
	}
	hits := stubCorporateResolvers(t, cfg)
	runLoopbackCore(t, cfg)
	for _, tc := range []struct {
		host      string
		reachable bool
		tags      []string
	}{
		{"app.corp.test", true, []string{TagDNSOVPN}},
		{"down.corp.test", true, []string{TagDNSOVPN, TagDNSOVPN + "-2"}},
		{"portal.int.example.ru", true, []string{TagDNSOVPN + "-3"}},
		{"intranet", true, []string{TagDNSOVPN}},
		{"absent.corp.test", false, []string{TagDNSOVPN}},
		{"absent.int.example.ru", false, []string{TagDNSOVPN + "-3"}},
		{"app.gone.corp.test", false, nil},
	} {
		t.Run(tc.host, func(t *testing.T) {
			var conn net.Conn
			var err error
			for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
				conn, err = net.DialTimeout("tcp4", addr, 100*time.Millisecond)
				if err == nil {
					break
				}
				time.Sleep(40 * time.Millisecond)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			dest := fmt.Sprintf("%s:%d", tc.host, target.Listener.Addr().(*net.TCPAddr).Port)
			_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nGET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", dest, dest, tc.host)
			if err != nil {
				t.Fatal(err)
			}
			response, err := io.ReadAll(conn)
			var got []string
			for len(hits) > 0 {
				h := <-hits
				if h.host != tc.host+"." {
					t.Errorf("unexpected DNS name %q", h.host)
				}
				got = append(got, h.tag)
			}
			got = slices.Compact(got)
			if !slices.Equal(got, tc.tags) {
				t.Errorf("CONNECT %s resolved via %v, want %v", tc.host, got, tc.tags)
			}
			if bytes.Contains(response, []byte("loopback-target")) != tc.reachable {
				t.Errorf("CONNECT %s reachability mismatch, response %q, error %v", tc.host, response, err)
			}
		})
	}
}
