package openvpn

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"myvpn/internal/model"
)

var (
	ovpnRemoteLineRe = regexp.MustCompile(`(?im)^\s*remote\s+([a-zA-Z0-9._-]+)(?:\s+\d+)?`)
	jsonServerHostRe = regexp.MustCompile(`"(?:serverHost|hostname|host)"\s*:\s*"([a-zA-Z0-9._-]+)"`)
	gatewayIPCache   sync.Map
)

// DiscoverGatewayIPs находит адреса серверов OpenVPN (из поля настроек и локальных профилей OpenVPN Connect / Tunnelblick на macOS)
// и резолвит их в IPv4 /32, чтобы исключить их из маршрутов нашего utun ещё до старта OpenVPN!
func DiscoverGatewayIPs(settings model.AppSettings) []string {
	hosts := DiscoverGatewayHosts(settings)
	var ips []string
	for _, h := range hosts {
		for _, ip := range resolveHostIPv4Cached(h) {
			ips = append(ips, ip+"/32")
		}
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
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if idx := strings.Index(s, ":"); idx != -1 {
		s = s[:idx]
	}
	if idx := strings.Index(s, "/"); idx != -1 {
		s = s[:idx]
	}
	if s == "" || s == "localhost" || s == "127.0.0.1" || s == "0.0.0.0" {
		return ""
	}
	return strings.ToLower(s)
}

func resolveHostIPv4Cached(host string) []string {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []string{ip4.String()}
		}
		return nil
	}
	if cached, ok := gatewayIPCache.Load(host); ok {
		return cached.([]string)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if ip4 := a.To4(); ip4 != nil && !ip4.IsLoopback() {
			out = append(out, ip4.String())
		}
	}
	out = uniqueSortedStrings(out)
	if len(out) > 0 {
		gatewayIPCache.Store(host, out)
	}
	return out
}
