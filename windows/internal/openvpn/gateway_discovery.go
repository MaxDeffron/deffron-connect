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

// DiscoverGatewayIPs находит адреса серверов OpenVPN (из поля настроек и локальных профилей OpenVPN Connect / GUI)
// и резолвит их в IPv4 /32, чтобы исключить их из маршрутов нашего TUN ещё до старта OpenVPN!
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

// DiscoverGatewayHosts собирает список доменов/IP шлюзов OpenVPN из настроек и папок профилей OpenVPN Connect v3 / GUI.
func DiscoverGatewayHosts(settings model.AppSettings) []string {
	var rawHosts []string
	if manual := strings.TrimSpace(settings.OpenVPN.GatewayHost); manual != "" {
		for _, part := range strings.FieldsFunc(manual, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
			if clean := cleanHost(part); clean != "" {
				rawHosts = append(rawHosts, clean)
			}
		}
	}

	appData := os.Getenv("APPDATA")
	localAppData := os.Getenv("LOCALAPPDATA")
	userProf := os.Getenv("USERPROFILE")
	progData := os.Getenv("ProgramData")

	var candidateFiles []string
	if appData != "" {
		m1, _ := filepath.Glob(filepath.Join(appData, "OpenVPN Connect", "profiles", "*.ovpn"))
		candidateFiles = append(candidateFiles, m1...)
		candidateFiles = append(candidateFiles, filepath.Join(appData, "OpenVPN Connect", "config.json"))
	}
	if localAppData != "" {
		m2, _ := filepath.Glob(filepath.Join(localAppData, "OpenVPN Connect", "profiles", "*.ovpn"))
		candidateFiles = append(candidateFiles, m2...)
	}
	if progData != "" {
		m3, _ := filepath.Glob(filepath.Join(progData, "OpenVPN Connect", "profiles", "*.ovpn"))
		candidateFiles = append(candidateFiles, m3...)
	}
	if userProf != "" {
		m4, _ := filepath.Glob(filepath.Join(userProf, "OpenVPN", "config", "*.ovpn"))
		m5, _ := filepath.Glob(filepath.Join(userProf, "OpenVPN", "config", "*", "*.ovpn"))
		candidateFiles = append(candidateFiles, append(m4, m5...)...)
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
