package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"myvpn/internal/model"
)

// ErrHappEncrypted возвращается, когда панель отдаёт проприетарно зашифрованный блоб happ://crypt*.
var ErrHappEncrypted = errors.New("подписка зашифрована закрытым RSA-ключом Happ (happ://crypt)")

func isHappEncryptedPayload(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "happ://crypt")
}

// tryParseStructuredJSON разбирает ответы подписок в форматах XRAY_JSON (массив или объект) и SINGBOX JSON.
func tryParseStructuredJSON(cleaned string) ([]model.Node, bool, error) {
	trimmed := strings.TrimSpace(cleaned)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false, nil
	}

	if trimmed[0] == '[' {
		var docs []xrayDoc
		if err := json.Unmarshal([]byte(trimmed), &docs); err != nil {
			return nil, false, nil
		}
		hasSingleDocs := false
		for _, d := range docs {
			if len(d.Routing.Balancers) == 0 {
				hasSingleDocs = true
				break
			}
		}
		var nodes []model.Node
		for _, d := range docs {
			// В Remnawave/Happ документы #AUTO (с routing.balancers) содержат копии тех же самых узлов #1..#N
			if hasSingleDocs && len(d.Routing.Balancers) > 0 {
				continue
			}
			nodes = append(nodes, extractXrayDocNodes(d)...)
		}
		nodes = dedupeXrayNodes(nodes)
		if len(nodes) == 0 {
			return nil, true, fmt.Errorf("в JSON-массиве подписки нет узлов, совместимых с ядром sing-box (XHTTP/mKCP не поддерживаются)")
		}
		return finalizeNodes(nodes), true, nil
	}

	// Одиночный JSON-объект: проверяем наличие protocol (Xray) или type (sing-box)
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &rawMap); err != nil {
		return nil, false, nil
	}
	if _, hasOut := rawMap["outbounds"]; !hasOut {
		if _, hasEp := rawMap["endpoints"]; !hasEp {
			return nil, false, nil
		}
	}

	// Пробуем как sing-box JSON (у outbounds поле "type")
	if sbNodes := tryExtractSingBoxJSON([]byte(trimmed)); len(sbNodes) > 0 {
		return finalizeNodes(sbNodes), true, nil
	}

	// Пробуем как одиночный Xray JSON (у outbounds поле "protocol")
	var xd xrayDoc
	if err := json.Unmarshal([]byte(trimmed), &xd); err == nil {
		if xNodes := extractXrayDocNodes(xd); len(xNodes) > 0 {
			return finalizeNodes(xNodes), true, nil
		}
	}

	return nil, true, fmt.Errorf("в JSON-конфигурации подписки не найдено поддерживаемых узлов")
}

type xrayDoc struct {
	Remarks   string         `json:"remarks"`
	Outbounds []xrayOutbound `json:"outbounds"`
	Routing   struct {
		Balancers []json.RawMessage `json:"balancers"`
	} `json:"routing"`
}

type xrayOutbound struct {
	Tag            string             `json:"tag"`
	Protocol       string             `json:"protocol"`
	Settings       xrayOutSettings    `json:"settings"`
	StreamSettings xrayStreamSettings `json:"streamSettings"`
}

type xrayOutSettings struct {
	Vnext []struct {
		Address string `json:"address"`
		Port    uint16 `json:"port"`
		Users   []struct {
			ID         string `json:"id"`
			Flow       string `json:"flow"`
			Security   string `json:"security"`
			AlterID    int    `json:"alterId"`
			Encryption string `json:"encryption"`
		} `json:"users"`
	} `json:"vnext"`
	Servers []struct {
		Address  string `json:"address"`
		Port     uint16 `json:"port"`
		Password string `json:"password"`
		Method   string `json:"method"`
		Users    []struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		} `json:"users"`
	} `json:"servers"`
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	Password string `json:"password"`
	Method   string `json:"method"`
}

type xrayStreamSettings struct {
	Network     string `json:"network"`
	Security    string `json:"security"`
	TLSSettings struct {
		ServerName    string   `json:"serverName"`
		AllowInsecure bool     `json:"allowInsecure"`
		ALPN          []string `json:"alpn"`
		Fingerprint   string   `json:"fingerprint"`
	} `json:"tlsSettings"`
	RealitySettings struct {
		ServerName  string `json:"serverName"`
		Fingerprint string `json:"fingerprint"`
		PublicKey   string `json:"publicKey"`
		Password    string `json:"password"`
		ShortID     string `json:"shortId"`
	} `json:"realitySettings"`
	WSSettings struct {
		Path    string            `json:"path"`
		Host    string            `json:"host"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
	GRPCSettings struct {
		ServiceName string `json:"serviceName"`
	} `json:"grpcSettings"`
	HTTPUpgradeSettings struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"httpupgradeSettings"`
	HTTPSettings struct {
		Path string   `json:"path"`
		Host []string `json:"host"`
	} `json:"httpSettings"`
}

func extractXrayDocNodes(d xrayDoc) []model.Node {
	var out []model.Node
	for _, ob := range d.Outbounds {
		proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
		switch proto {
		case "freedom", "blackhole", "dns", "loopback", "":
			continue
		}
		if isUnsupportedV2RayNet(ob.StreamSettings.Network) {
			continue
		}
		name := firstNonEmpty(d.Remarks, ob.Tag)
		tlsCfg, trCfg := convertXrayStream(ob.StreamSettings)

		switch proto {
		case "vless", "vmess":
			for _, vn := range ob.Settings.Vnext {
				if vn.Address == "" || len(vn.Users) == 0 {
					continue
				}
				u := vn.Users[0]
				flow := u.Flow
				if trCfg.Type != "" {
					flow = ""
				}
				n := model.Node{
					Name: name, Server: vn.Address, Port: vn.Port,
					UUID: u.ID, Flow: flow, Security: u.Security, AlterID: u.AlterID,
					PacketEncoding: "xudp", TLS: tlsCfg, Transport: trCfg,
				}
				if proto == "vless" {
					n.Protocol = model.ProtoVLESS
				} else {
					n.Protocol = model.ProtoVMess
				}
				if n.TLS.Enabled && n.TLS.ServerName == "" {
					n.TLS.ServerName = vn.Address
				}
				out = append(out, n)
			}
		case "trojan", "shadowsocks", "socks", "http":
			servers := ob.Settings.Servers
			if len(servers) == 0 && ob.Settings.Address != "" {
				n := model.Node{
					Name: name, Server: ob.Settings.Address, Port: ob.Settings.Port,
					Password: ob.Settings.Password, Method: ob.Settings.Method,
					TLS: tlsCfg, Transport: trCfg,
				}
				n.Protocol = mapXrayServerProto(proto)
				out = append(out, n)
				continue
			}
			for _, srv := range servers {
				if srv.Address == "" {
					continue
				}
				n := model.Node{
					Name: name, Server: srv.Address, Port: srv.Port,
					Password: srv.Password, Method: srv.Method,
					Protocol: mapXrayServerProto(proto), TLS: tlsCfg, Transport: trCfg,
				}
				if len(srv.Users) > 0 {
					n.Username = srv.Users[0].User
					n.Password = srv.Users[0].Pass
				}
				if n.TLS.Enabled && n.TLS.ServerName == "" {
					n.TLS.ServerName = srv.Address
				}
				out = append(out, n)
			}
		}
	}
	return out
}

func mapXrayServerProto(proto string) model.ProtocolType {
	switch proto {
	case "trojan":
		return model.ProtoTrojan
	case "shadowsocks":
		return model.ProtoShadowsocks
	case "http":
		return model.ProtoHTTP
	default:
		return model.ProtoSOCKS
	}
}

func convertXrayStream(st xrayStreamSettings) (model.TLSConfig, model.TransportConfig) {
	var tlsCfg model.TLSConfig
	switch strings.ToLower(st.Security) {
	case "reality":
		tlsCfg = model.TLSConfig{
			Enabled:         true,
			RealityEnabled:  true,
			ServerName:      st.RealitySettings.ServerName,
			UTLSFingerprint: firstNonEmpty(st.RealitySettings.Fingerprint, "chrome"),
			RealityPubKey:   firstNonEmpty(st.RealitySettings.PublicKey, st.RealitySettings.Password),
			RealityShortID:  st.RealitySettings.ShortID,
		}
	case "tls", "xtls":
		tlsCfg = model.TLSConfig{
			Enabled:         true,
			ServerName:      st.TLSSettings.ServerName,
			Insecure:        st.TLSSettings.AllowInsecure,
			ALPN:            st.TLSSettings.ALPN,
			UTLSFingerprint: st.TLSSettings.Fingerprint,
		}
	}

	var tr model.TransportConfig
	switch strings.ToLower(st.Network) {
	case "ws", "websocket":
		host := st.WSSettings.Host
		if host == "" && st.WSSettings.Headers != nil {
			host = firstNonEmpty(st.WSSettings.Headers["Host"], st.WSSettings.Headers["host"])
		}
		tr = model.TransportConfig{Type: "ws", Path: firstNonEmpty(st.WSSettings.Path, "/"), Host: host}
		applyWSEarlyDataPath(&tr)
		if host != "" {
			tr.Headers = map[string]string{"Host": host}
		}
	case "grpc", "gun":
		tr = model.TransportConfig{Type: "grpc", ServiceName: normalizeGRPCServiceName(st.GRPCSettings.ServiceName)}
	case "httpupgrade":
		tr = model.TransportConfig{Type: "httpupgrade", Path: firstNonEmpty(st.HTTPUpgradeSettings.Path, "/"), Host: st.HTTPUpgradeSettings.Host}
	case "h2", "http":
		var host string
		if len(st.HTTPSettings.Host) > 0 {
			host = st.HTTPSettings.Host[0]
		}
		tr = model.TransportConfig{Type: "http", Path: firstNonEmpty(st.HTTPSettings.Path, "/"), Host: host}
	}
	return tlsCfg, tr
}

func dedupeXrayNodes(nodes []model.Node) []model.Node {
	seen := make(map[string]bool, len(nodes))
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		sig := fmt.Sprintf("%s|%s|%d|%s|%s|%s|%s|%s|%s",
			n.Protocol, n.Server, n.Port, n.UUID, n.Password,
			n.TLS.ServerName, n.Transport.Type, n.Transport.ServiceName, n.Transport.Path)
		if seen[sig] {
			continue
		}
		seen[sig] = true
		out = append(out, n)
	}
	return out
}

func tryExtractSingBoxJSON(raw []byte) []model.Node {
	var doc struct {
		Outbounds []struct {
			Type           string `json:"type"`
			Tag            string `json:"tag"`
			Server         string `json:"server"`
			ServerPort     uint16 `json:"server_port"`
			UUID           string `json:"uuid"`
			Flow           string `json:"flow"`
			PacketEncoding string `json:"packet_encoding"`
			Security       string `json:"security"`
			AlterID        int    `json:"alter_id"`
			Password       string `json:"password"`
			Username       string `json:"username"`
			Method         string `json:"method"`
			UpMbps         int    `json:"up_mbps"`
			DownMbps       int    `json:"down_mbps"`
			Congestion     string `json:"congestion_control"`
			UDPRelayMode   string `json:"udp_relay_mode"`
			Obfs           struct {
				Type     string `json:"type"`
				Password string `json:"password"`
			} `json:"obfs"`
			TLS struct {
				Enabled    bool     `json:"enabled"`
				ServerName string   `json:"server_name"`
				Insecure   bool     `json:"insecure"`
				ALPN       []string `json:"alpn"`
				UTLS       struct {
					Fingerprint string `json:"fingerprint"`
				} `json:"utls"`
				Reality struct {
					Enabled   bool   `json:"enabled"`
					PublicKey string `json:"public_key"`
					ShortID   string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
			Transport model.TransportConfig `json:"transport"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var nodes []model.Node
	for _, ob := range doc.Outbounds {
		t := strings.ToLower(ob.Type)
		switch t {
		case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "socks", "http":
			if ob.Server == "" || ob.ServerPort == 0 {
				continue
			}
			nodes = append(nodes, model.Node{
				Name: ob.Tag, Protocol: model.ProtocolType(t), Server: ob.Server, Port: ob.ServerPort,
				UUID: ob.UUID, Flow: ob.Flow, PacketEncoding: ob.PacketEncoding,
				Security: ob.Security, AlterID: ob.AlterID, Password: ob.Password,
				Username: ob.Username, Method: ob.Method, ObfsType: ob.Obfs.Type, ObfsPassword: ob.Obfs.Password,
				UpMbps: ob.UpMbps, DownMbps: ob.DownMbps, CongestionCtrl: ob.Congestion, UDPRelayMode: ob.UDPRelayMode,
				TLS: model.TLSConfig{
					Enabled: ob.TLS.Enabled, ServerName: ob.TLS.ServerName, Insecure: ob.TLS.Insecure,
					ALPN: ob.TLS.ALPN, UTLSFingerprint: ob.TLS.UTLS.Fingerprint,
					RealityEnabled: ob.TLS.Reality.Enabled, RealityPubKey: ob.TLS.Reality.PublicKey, RealityShortID: ob.TLS.Reality.ShortID,
				},
				Transport: ob.Transport,
			})
		}
	}
	return nodes
}
