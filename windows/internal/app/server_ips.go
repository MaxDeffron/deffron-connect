package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// Literal addresses are always usable. Never resolve a subscription hostname
// during a dry run or fall back to OS DNS if an encrypted resolver fails.
func serverExclusions(ctx context.Context, nodes []model.Node, directDNS string, dryRun bool) ([]string, error) {
	hosts := make(map[string]bool)
	var results []string
	for _, node := range nodes {
		host := strings.ToLower(strings.TrimSpace(node.Server))
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			if addr.Zone() == "" {
				results = append(results, addr.Unmap().String())
			}
		} else if !dryRun && host != "" && len(hosts) < 10 {
			hosts[host] = true
		}
	}
	if len(hosts) != 0 {
		server, err := configgen.DirectDNSServer(directDNS)
		if err != nil {
			return nil, err
		}
		if server["type"] == "h3" || server["type"] == "quic" {
			return nil, errors.New("Для исключения VPN-серверов из DPI используйте прямой DNS через HTTPS, TLS, TCP, UDP или local")
		}
		// Bound all host lookups together, even for a large profile.
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		tr := &http.Transport{ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		var mu sync.Mutex
		var group sync.WaitGroup
		for host := range hosts {
			group.Go(func() {
				ips := lookupServer(lookupCtx, host, server, tr)
				mu.Lock()
				defer mu.Unlock()
				for _, ip := range ips {
					if ip.IsValid() {
						results = append(results, ip.Unmap().String())
					}
				}
			})
		}
		group.Wait()
	}
	slices.Sort(results)
	return slices.Compact(results), nil
}

func lookupServer(ctx context.Context, host string, server map[string]any, tr http.RoundTripper) []netip.Addr {
	scheme, _ := server["type"].(string)
	address, _ := server["server"].(string)
	port, _ := server["server_port"].(uint16)
	if scheme == "local" {
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		return ips
	}
	if address == "" {
		return nil
	}
	if scheme == "https" {
		path, _ := server["path"].(string)
		if path == "" {
			path = "/dns-query"
		}
		if port == 0 {
			port = 443
		}
		u := url.URL{Scheme: "https", Host: net.JoinHostPort(address, strconv.Itoa(int(port))), Path: path}
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var v6 []netip.Addr
		var group sync.WaitGroup
		group.Go(func() { v6 = lookupDoH(ctx, client, u.String(), host, dnsmessage.TypeAAAA) })
		v4 := lookupDoH(ctx, client, u.String(), host, dnsmessage.TypeA)
		group.Wait()
		return append(v4, v6...)
	}
	if scheme != "udp" && scheme != "tcp" && scheme != "tls" {
		return nil
	}
	if port == 0 {
		port = 53
		if scheme == "tls" {
			port = 853
		}
	}
	addr := net.JoinHostPort(address, strconv.Itoa(int(port)))
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if scheme == "tls" {
			return (&tls.Dialer{}).DialContext(ctx, "tcp", addr)
		}
		if scheme == "tcp" {
			network = "tcp"
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	ips, _ := resolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
	return ips
}

func lookupDoH(ctx context.Context, client *http.Client, endpoint, host string, kind dnsmessage.Type) []netip.Addr {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil
	}
	q := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	wire, err := msg.Pack()
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	var answer dnsmessage.Message
	if err != nil || len(data) > 65535 || answer.Unpack(data) != nil || !answer.Response || answer.Truncated || answer.RCode != dnsmessage.RCodeSuccess || len(answer.Questions) != 1 || answer.Questions[0] != q {
		return nil
	}
	// Exclude only addresses for this hostname or its canonical target.
	// Ignore unrelated records and reject a malformed alias chain.
	aliases := make(map[string]string)
	for _, rr := range answer.Answers {
		if cname, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && rr.Header.Class == dnsmessage.ClassINET {
			aliases[strings.ToLower(rr.Header.Name.String())] = strings.ToLower(cname.CNAME.String())
		}
	}
	target := strings.ToLower(name.String())
	for hops := 0; aliases[target] != ""; hops++ {
		if hops >= len(aliases) {
			return nil
		}
		target = aliases[target]
	}
	var ips []netip.Addr
	for _, rr := range answer.Answers {
		if rr.Header.Class != dnsmessage.ClassINET || rr.Header.Type != kind || !strings.EqualFold(rr.Header.Name.String(), target) {
			continue
		}
		switch a := rr.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, netip.AddrFrom4(a.A))
		case *dnsmessage.AAAAResource:
			ips = append(ips, netip.AddrFrom16(a.AAAA))
		}
	}
	return ips
}
