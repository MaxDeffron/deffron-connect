package configgen

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"myvpn/internal/model"
)

// applyLayer4Final завершает конвейер: обход локальной сети (LAN), FakeDNS (если включён) и базовые DNS серверы.
func applyLayer4Final(ctx *BuildContext, settings model.AppSettings) error {
	// Базовые DNS-серверы: Remote DNS (через прокси-туннель) и Direct DNS (напрямую, по умолчанию 1.1.1.1)
	remoteDNS, err := buildDNSServerEntry(TagDNSRemote, settings.RemoteDNS, TagProxySelect)
	if err != nil {
		return err
	}
	directDNS, err := DirectDNSServer(settings.DirectDNS)
	if err != nil {
		return err
	}
	servers := []map[string]any{remoteDNS, directDNS}
	servers = append(servers, ctx.DNSServers...)

	perAppActive := settings.PerApp.Mode == model.PerAppWhitelist || settings.PerApp.Mode == model.PerAppBlacklist
	if settings.EnableFakeDNS && !perAppActive && !settings.DPI.Enabled {
		servers = append(servers, map[string]any{
			"type":        "fakeip",
			"tag":         TagDNSFake,
			"inet4_range": "198.18.0.0/15",
			"inet6_range": "fc00::/18",
		})
	}
	ctx.DNSServers = servers

	// Блокировка утечек WebRTC STUN ставится строго ПОСЛЕ прямых слоёв (OpenVPN, «Мимо VPN», прямой DPI Discord/игр, .ru/Яндекс.Телемост)
	// и ДО BypassLAN: прямые звонки Discord/Телемоста и игры работают без дропа STUN, а весь браузерный трафик в VPN защищён от утечек IP!
	if settings.BlockWebRTC && settings.PerApp.Mode != model.PerAppWhitelist {
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			Protocol: []string{"stun"},
			Action:   "reject",
		})
	}

	// Обход локальной домашней сети (ставится строго ниже Layer 1 OpenVPN, чтобы не перехватить 10.x.x.x у работы!)
	if settings.BypassLAN {
		ctx.RouteRules = append(ctx.RouteRules, RouteRule{
			IPIsPrivate: true,
			Action:      "route",
			Outbound:    TagDirect,
		})
	}
	return nil
}

// DirectDNSServer also supplies the exact transport for DPI server exclusions.
func DirectDNSServer(value string) (map[string]any, error) {
	return buildDNSServerEntry(TagDNSDirect, value, "")
}

func buildDNSServerEntry(tag, rawAddr, detour string) (map[string]any, error) {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" {
		addr = "8.8.8.8"
		if tag == TagDNSDirect {
			addr = "1.1.1.1"
		}
	}
	if addr == "local" {
		return map[string]any{"type": "local", "tag": tag}, nil
	}

	entry := map[string]any{"type": "udp", "tag": tag}
	host := addr
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, ErrInvalidDNS
		}
		switch u.Scheme {
		case "udp", "tcp", "tls", "quic":
			if u.Path != "" && u.Path != "/" {
				return nil, ErrInvalidDNS
			}
		case "https", "h3":
		default:
			return nil, ErrInvalidDNS
		}
		host = u.Hostname()
		entry["type"] = u.Scheme
		if u.Port() != "" {
			n, err := strconv.ParseUint(u.Port(), 10, 16)
			if err != nil || n == 0 {
				return nil, ErrInvalidDNS
			}
			entry["server_port"] = uint16(n)
		}
		if u.Path != "" && u.Path != "/dns-query" && (u.Scheme == "https" || u.Scheme == "h3") {
			entry["path"] = u.Path
		}
	} else if ep, err := netip.ParseAddrPort(addr); err == nil {
		if ep.Port() == 0 {
			return nil, ErrInvalidDNS
		}
		host = ep.Addr().String()
		entry["server_port"] = ep.Port()
	} else if isDoHCapablePublicIP(addr) {
		entry["type"] = "https"
	}
	entry["server"] = host
	if detour != "" {
		entry["detour"] = detour
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if strings.ContainsAny(host, ":/ ") {
			return nil, ErrInvalidDNS
		}
		if tag == TagDNSDirect {
			// A bootstrap resolver cannot use itself to resolve its own name.
			return nil, errors.New("Для прямого DNS укажите IP-адрес, URL с IP-адресом или local")
		}
		entry["domain_resolver"] = TagDNSDirect
	}
	return entry, nil
}

func isDoHCapablePublicIP(ip string) bool {
	switch ip {
	case "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9":
		return true
	default:
		return false
	}
}
