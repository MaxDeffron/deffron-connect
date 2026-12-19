package configgen

import (
	"fmt"
	"strings"

	"myvpn/internal/model"
)

const (
	TagProxySelect = "proxy-select"
	TagAutoBest    = "auto"
	TagDirect      = "direct"
	TagDirectOVPN  = "direct-ovpn"
	TagDNSRemote   = "dns-remote"
	TagDNSDirect   = "dns-direct"
	TagDNSRu       = "dns-ru"
	TagDNSFake     = "dns-fake"
	TagDNSOVPN     = "dns-ovpn"
)

func buildNodeOutboundOrEndpoint(node model.Node, settings model.AppSettings) (map[string]any, *Endpoint, error) {
	if node.Protocol == model.ProtoWireGuard {
		ep := buildWireGuardEndpoint(node)
		return nil, &ep, nil
	}

	out := map[string]any{
		"tag":         node.Tag,
		"server":      node.Server,
		"server_port": node.Port,
	}

	switch node.Protocol {
	case model.ProtoVLESS:
		out["type"] = "vless"
		out["uuid"] = node.UUID
		if node.Flow != "" && node.Transport.Type == "" {
			out["flow"] = node.Flow
		}
		if node.PacketEncoding != "" {
			out["packet_encoding"] = node.PacketEncoding
		}
		applyTLSAndTransport(out, node, settings)

	case model.ProtoVMess:
		out["type"] = "vmess"
		out["uuid"] = node.UUID
		out["security"] = defaultStr(node.Security, "auto")
		out["alter_id"] = node.AlterID
		if node.PacketEncoding != "" {
			out["packet_encoding"] = node.PacketEncoding
		}
		applyTLSAndTransport(out, node, settings)

	case model.ProtoTrojan:
		out["type"] = "trojan"
		out["password"] = node.Password
		applyTLSAndTransport(out, node, settings)

	case model.ProtoShadowsocks:
		out["type"] = "shadowsocks"
		out["method"] = node.Method
		out["password"] = node.Password
		if node.Plugin != "" {
			out["plugin"] = node.Plugin
			if node.PluginOpts != "" {
				out["plugin_opts"] = node.PluginOpts
			}
		}

	case model.ProtoHysteria2:
		out["type"] = "hysteria2"
		out["password"] = node.Password
		if node.UpMbps > 0 {
			out["up_mbps"] = node.UpMbps
		}
		if node.DownMbps > 0 {
			out["down_mbps"] = node.DownMbps
		}
		if node.ObfsType != "" && !strings.EqualFold(node.ObfsType, "none") && !strings.EqualFold(node.ObfsType, "plain") {
			out["obfs"] = map[string]any{
				"type":     node.ObfsType,
				"password": node.ObfsPassword,
			}
		}
		out["tls"] = buildTLSObject(node.TLS, false)

	case model.ProtoTUIC:
		out["type"] = "tuic"
		out["uuid"] = node.UUID
		out["password"] = node.Password
		out["congestion_control"] = defaultStr(node.CongestionCtrl, "bbr")
		out["udp_relay_mode"] = defaultStr(node.UDPRelayMode, "native")
		if node.ZeroRTTHandshake {
			out["zero_rtt_handshake"] = true
		}
		out["tls"] = buildTLSObject(node.TLS, false)

	case model.ProtoSOCKS:
		out["type"] = "socks"
		out["version"] = "5"
		if node.Username != "" {
			out["username"] = node.Username
			out["password"] = node.Password
		}

	case model.ProtoHTTP:
		out["type"] = "http"
		if node.Username != "" {
			out["username"] = node.Username
			out["password"] = node.Password
		}
		if node.TLS.Enabled {
			out["tls"] = buildTLSObject(node.TLS, settings.TLSTricks)
		}

	default:
		return nil, nil, fmt.Errorf("неподдерживаемый протокол ноды: %s", node.Protocol)
	}

	return out, nil, nil
}

func buildWireGuardEndpoint(node model.Node) Endpoint {
	addrs := node.WG.LocalAddresses
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	peer := WireGuardPeer{
		Address:      node.Server,
		Port:         node.Port,
		PublicKey:    node.WG.PeerPublicKey,
		PreSharedKey: node.WG.PreSharedKey,
		AllowedIPs:   []string{"0.0.0.0/0", "::/0"},
		Reserved:     node.WG.Reserved,
	}
	return Endpoint{
		Type:       "wireguard",
		Tag:        node.Tag,
		Address:    addrs,
		PrivateKey: node.WG.PrivateKey,
		MTU:        node.WG.MTU,
		Peers:      []WireGuardPeer{peer},
	}
}

func applyTLSAndTransport(out map[string]any, node model.Node, settings model.AppSettings) {
	if node.TLS.Enabled {
		out["tls"] = buildTLSObject(node.TLS, settings.TLSTricks)
	}
	if tr := buildTransportObject(node.Transport); tr != nil {
		out["transport"] = tr
	}
}

func buildTLSObject(t model.TLSConfig, tlsTricks bool) map[string]any {
	tlsMap := map[string]any{
		"enabled": true,
	}
	if t.ServerName != "" {
		tlsMap["server_name"] = t.ServerName
	}
	if t.Insecure {
		tlsMap["insecure"] = true
	}
	if len(t.ALPN) > 0 {
		tlsMap["alpn"] = t.ALPN
	}
	if t.UTLSFingerprint != "" {
		tlsMap["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": t.UTLSFingerprint,
		}
	}
	if t.RealityEnabled {
		tlsMap["reality"] = map[string]any{
			"enabled":    true,
			"public_key": t.RealityPubKey,
			"short_id":   t.RealityShortID,
		}
	}
	if tlsTricks {
		// В sing-box 1.14+ TCP-фрагментация TLS ClientHello ("fragment": true) работает и для TLS, и для Reality
		// (помогает пробивать фильтрацию 2-пакетного Post-Quantum X25519MLKEM768 ClientHello на ТСПУ).
		tlsMap["fragment"] = true
		if !t.RealityEnabled {
			tlsMap["record_fragment"] = true
		}
	}
	return tlsMap
}

func buildTransportObject(tr model.TransportConfig) map[string]any {
	switch tr.Type {
	case "ws":
		m := map[string]any{"type": "ws", "path": defaultStr(tr.Path, "/")}
		if len(tr.Headers) > 0 {
			m["headers"] = tr.Headers
		}
		if tr.MaxEarlyData > 0 {
			m["max_early_data"] = tr.MaxEarlyData
			m["early_data_header_name"] = defaultStr(tr.EarlyDataHeaderName, "Sec-WebSocket-Protocol")
		}
		return m
	case "grpc":
		m := map[string]any{
			"type":         "grpc",
			"idle_timeout": "15s",
			"ping_timeout": "15s",
		}
		if tr.ServiceName != "" {
			sn := tr.ServiceName
			for len(sn) > 0 && sn[0] == '/' {
				sn = sn[1:]
			}
			if sn != "" {
				m["service_name"] = sn
			}
		}
		return m
	case "http":
		m := map[string]any{"type": "http", "path": defaultStr(tr.Path, "/")}
		if tr.Host != "" {
			m["host"] = []string{tr.Host}
		}
		return m
	case "httpupgrade":
		m := map[string]any{"type": "httpupgrade", "path": defaultStr(tr.Path, "/")}
		if tr.Host != "" {
			m["host"] = tr.Host
		}
		return m
	default:
		return nil
	}
}

func defaultStr(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}
