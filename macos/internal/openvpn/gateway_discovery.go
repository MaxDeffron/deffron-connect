package openvpn

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"myvpn/internal/model"
)

var (
	ovpnRemoteLineRe = regexp.MustCompile(`(?im)^\s*remote\s+([a-zA-Z0-9._:\[\]-]+)(?:\s+\d+)?`)
	jsonServerHostRe = regexp.MustCompile(`"(?:serverHost|hostname|host)"\s*:\s*"([a-zA-Z0-9._:\[\]-]+)"`)
	gatewayIPCache   sync.Map
)

// Use the OS resolver for corporate OpenVPN hosts, including private zones.
// Limit the complete discovery pass so shutdown and reconnect stay responsive.
func DiscoverGatewayIPs(settings model.AppSettings) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var ips []string
	for _, host := range DiscoverGatewayHosts(settings) {
		ips = append(ips, resolveGateway(ctx, host, time.Now(), net.DefaultResolver.LookupNetIP)...)
	}
	return uniqueSortedStrings(ips)
}

// DiscoverGatewayHosts собирает список доменов/IP шлюзов OpenVPN из настроек и папок профилей OpenVPN Connect / Tunnelblick / Viscosity на macOS.
func DiscoverGatewayHosts(settings model.AppSettings) []string {
	var rawHosts []string
	if manual := strings.TrimSpace(settings.OpenVPN.GatewayHost); manual != "" {
		for _, part := range strings.FieldsFunc(manual, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
			if clean := cleanHost(part); clean != "" {
				rawHosts = append(rawHosts, clean)
			}
		}
	}

	home, _ := os.UserHomeDir()
	var globs []string
	var candidateFiles []string

	if home != "" {
		globs = append(globs,
			filepath.Join(home, "Library", "Application Support", "OpenVPN Connect", "profiles", "*.ovpn"),
			filepath.Join(home, "Library", "Application Support", "Tunnelblick", "Configurations", "*.tblk", "Contents", "Resources", "*.ovpn"),
			filepath.Join(home, "Library", "Application Support", "Viscosity", "OpenVPN", "*", "*.conf"),
			filepath.Join(home, ".openvpn", "*.ovpn"),
			filepath.Join(home, "OpenVPN", "*.ovpn"),
		)
		candidateFiles = append(candidateFiles,
			filepath.Join(home, "Library", "Application Support", "OpenVPN Connect", "config.json"),
		)
	}
	globs = append(globs,
		filepath.Join("/Library", "Application Support", "Tunnelblick", "Shared", "*.tblk", "Contents", "Resources", "*.ovpn"),
	)

	for _, pattern := range globs {
		if matches, err := filepath.Glob(pattern); err == nil {
			candidateFiles = append(candidateFiles, matches...)
		}
	}

	for _, f := range candidateFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		txt := string(b)
		if strings.HasSuffix(strings.ToLower(f), ".json") {
			for _, m := range jsonServerHostRe.FindAllStringSubmatch(txt, -1) {
				if h := cleanHost(m[1]); h != "" {
					rawHosts = append(rawHosts, h)
				}
			}
		} else {
			for _, m := range ovpnRemoteLineRe.FindAllStringSubmatch(txt, -1) {
				if h := cleanHost(m[1]); h != "" {
					rawHosts = append(rawHosts, h)
				}
			}
		}
	}
	return uniqueSortedStrings(rawHosts)
}

func cleanHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	s, _, _ = strings.Cut(s, "/")
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if addr, err := netip.ParseAddr(s); err == nil {
		if !usableGateway(addr) {
			return ""
		}
		return addr.Unmap().String()
	}
	if s == "" || s == "localhost" || strings.ContainsAny(s, "@[]:?#") {
		return ""
	}
	return s
}

func usableGateway(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && ip.Unmap().IsGlobalUnicast()
}

type gatewayEntry struct {
	prefixes []string
	expires  time.Time
}

func resolveGateway(ctx context.Context, host string, now time.Time, lookup func(context.Context, string, string) ([]netip.Addr, error)) []string {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !usableGateway(ip) {
			return nil
		}
		ip = ip.Unmap()
		return []string{netip.PrefixFrom(ip, ip.BitLen()).String()}
	}
	if v, ok := gatewayIPCache.Load(host); ok {
		entry := v.(gatewayEntry)
		if now.Before(entry.expires) {
			return entry.prefixes
		}
	}
	addrs, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil
	}
	var out []string
	for _, ip := range addrs {
		if usableGateway(ip) {
			ip = ip.Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	out = uniqueSortedStrings(out)
	if len(out) > 0 {
		gatewayIPCache.Store(host, gatewayEntry{out, now.Add(5 * time.Minute)})
	}
	return out
}

// Keep the resolver order advertised by the adapter. Sorting IP strings
// silently promotes a secondary resolver to primary.
func orderedServers(values []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
