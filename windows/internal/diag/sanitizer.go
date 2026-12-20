package diag

import (
	"encoding/json"
	"slices"
	"strings"
)

const (
	RedactedPlaceholder = "<redacted>"
	maxConfigItems      = 16
)

func known(value string, allowed ...string) string {
	if slices.Contains(allowed, value) {
		return value
	}
	return RedactedPlaceholder
}

func resolver(value string) string {
	return known(value, "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "77.88.8.8", "77.88.8.1", "127.0.0.1", "local")
}

func formatJSON(value any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return "{}"
	}
	return strings.TrimSpace(b.String())
}

// SanitizeSingConfigJSON оставляет только известные поля и значения.
// Новые поля, пользовательские имена ключей и содержимое списков правил не экспортируются.
func SanitizeSingConfigJSON(raw []byte) string {
	if len(raw) == 0 {
		return "{}"
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil || root == nil {
		return `{"error": "не удалось разобрать JSON конфига для маскирования"}`
	}
	summary := configSummary("", root)
	// Выбранная нода может не попасть в первые элементы большой подписки.
	if selected := selectedNode(root); selected != nil {
		summary["selected_node"] = selected
	}
	return formatJSON(summary)
}

func selectedNode(root map[string]any) map[string]any {
	outbounds, _ := root["outbounds"].([]any)
	var tag string
	for _, item := range outbounds {
		node, _ := item.(map[string]any)
		if node["type"] == "selector" && node["tag"] == "proxy-select" {
			tag, _ = node["default"].(string)
			break
		}
	}
	if tag == "" || tag == "auto" {
		return nil
	}
	for _, key := range []string{"outbounds", "endpoints"} {
		list, _ := root[key].([]any)
		for _, item := range list {
			node, _ := item.(map[string]any)
			if node["tag"] == tag {
				return configSummary(key, node)
			}
		}
	}
	return nil
}

func configSummary(section string, node map[string]any) map[string]any {
	out := make(map[string]any)
	for key, value := range node {
		text, _ := value.(string)
		switch key {
		case "log", "dns", "route", "experimental", "cache_file", "clash_api", "default_domain_resolver",
			"tls", "utls", "reality", "transport", "obfs":
			if child, ok := value.(map[string]any); ok {
				out[key] = configSummary(key, child)
			}
		case "servers", "rules", "inbounds", "outbounds", "endpoints", "peers":
			items, ok := value.([]any)
			if !ok {
				continue
			}
			out[key+"_count"] = len(items)
			if key == "outbounds" && section == "outbounds" {
				// Внутри selector/urltest перечислены имена серверов.
				continue
			}
			items = items[:min(len(items), maxConfigItems)]
			sample := make([]map[string]any, 0, len(items))
			for _, item := range items {
				if child, ok := item.(map[string]any); ok {
					sample = append(sample, configSummary(key, child))
				}
			}
			out[key] = sample
		case "domain", "domain_suffix", "domain_regex", "process_name", "process_path", "process_path_regex",
			"ip_cidr", "route_exclude_address", "allowed_ips":
			if items, ok := value.([]any); ok {
				out[key+"_count"] = len(items)
			}
		case "enabled", "disabled", "timestamp", "insecure", "fragment", "record_fragment", "auto_route",
			"strict_route", "auto_detect_interface", "find_process", "ip_is_private", "store_fakeip",
			"disable_cache", "zero_rtt_handshake", "interrupt_exist_connections", "set_system_proxy":
			if flag, ok := value.(bool); ok {
				out[key] = flag
			}
		case "port", "server_port", "listen_port", "mtu", "ip_version", "tolerance", "max_early_data":
			if n, ok := value.(float64); ok && n >= 0 && n <= 65535 && n == float64(int(n)) {
				out[key] = n
			}
		case "type":
			out[key] = known(text, "tun", "mixed", "selector", "urltest", "direct", "vless", "vmess", "trojan",
				"shadowsocks", "hysteria2", "tuic", "wireguard", "socks", "http", "ws", "grpc", "httpupgrade",
				"salamander", "udp", "tcp", "tls", "quic", "https", "h3", "local", "fakeip")
		case "tag", "default", "outbound", "final", "detour", "domain_resolver":
			out[key] = known(text, "tun-in", "mixed-in", "proxy-select", "auto", "direct", "direct-ovpn",
				"dns-remote", "dns-direct", "dns-ru", "dns-fake", "dns-ovpn")
		case "server":
			switch section {
			case "servers":
				out[key] = resolver(text)
			case "rules", "default_domain_resolver":
				out[key] = known(text, "dns-remote", "dns-direct", "dns-ru", "dns-fake", "dns-ovpn")
			default:
				out[key] = RedactedPlaceholder
			}
		case "listen":
			out[key] = known(text, "127.0.0.1", "0.0.0.0", "::1", "::")
		case "interface_name":
			out[key] = known(text, "myvpn-tun", "deffron-tun")
		case "address", "protocol":
			out[key] = RedactedPlaceholder
			if items, ok := value.([]any); ok && len(items) <= 2 {
				var safe []string
				for _, item := range items {
					v, _ := item.(string)
					safe = append(safe, known(v, "172.20.0.1/30", "fdfe:dcba:9875::1/126", "stun", "dns"))
				}
				out[key] = safe
			}
		case "strategy":
			out[key] = known(text, "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is")
		case "action":
			out[key] = known(text, "route", "reject", "hijack-dns", "sniff")
		case "flow":
			out[key] = known(text, "xtls-rprx-vision")
		case "level":
			out[key] = logLevel(text)
		case "url":
			out[key] = known(text, "https://cp.cloudflare.com/generate_204")
		case "secret", "username", "password", "uuid", "server_name", "public_key", "private_key", "pre_shared_key",
			"reserved", "short_id", "headers", "path", "bind_interface", "service_name", "plugin_opts":
			out[key] = RedactedPlaceholder
		}
	}
	return out
}
