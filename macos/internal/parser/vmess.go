package parser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"myvpn/internal/model"
)

type vmessJSON struct {
	PS   string      `json:"ps"`
	Add  string      `json:"add"`
	Port interface{} `json:"port"`
	ID   string      `json:"id"`
	Aid  interface{} `json:"aid"`
	Scy  string      `json:"scy"`
	Net  string      `json:"net"`
	Type string      `json:"type"`
	Host string      `json:"host"`
	Path string      `json:"path"`
	TLS  string      `json:"tls"`
	SNI  string      `json:"sni"`
	ALPN string      `json:"alpn"`
	Fp   string      `json:"fp"`
}

func parseVMess(rawURI string) (model.Node, error) {
	payload := strings.TrimSpace(rawURI[len("vmess://"):])
	var fragRemark string
	if idx := strings.Index(payload, "#"); idx != -1 {
		fragRemark = decodeFragment(payload[idx+1:])
		payload = strings.TrimSpace(payload[:idx])
	}
	if strings.Contains(payload, "@") {
		return parseVMessURI(rawURI)
	}

	decoded, ok := decodeAnyBase64(payload)
	if !ok {
		return model.Node{}, fmt.Errorf("не удалось декодировать Base64 в vmess://")
	}

	var vj vmessJSON
	if err := json.Unmarshal([]byte(decoded), &vj); err != nil {
		return model.Node{}, fmt.Errorf("некорректный JSON в vmess://: %w", err)
	}

	port := parseFlexPort(vj.Port)
	if vj.Add == "" || port == 0 || vj.ID == "" {
		return model.Node{}, fmt.Errorf("неполные поля add/port/id в vmess://")
	}

	scy := strings.TrimSpace(vj.Scy)
	if scy == "" {
		scy = "auto"
	}

	var tlsCfg model.TLSConfig
	if strings.EqualFold(vj.TLS, "tls") {
		tlsCfg.Enabled = true
		tlsCfg.ServerName = firstNonEmpty(vj.SNI, vj.Host, vj.Add)
		tlsCfg.UTLSFingerprint = strings.TrimSpace(vj.Fp)
		if vj.ALPN != "" {
			for _, a := range strings.Split(vj.ALPN, ",") {
				if trimmed := strings.TrimSpace(a); trimmed != "" {
					tlsCfg.ALPN = append(tlsCfg.ALPN, trimmed)
				}
			}
		}
	}

	var tr model.TransportConfig
	switch strings.ToLower(strings.TrimSpace(vj.Net)) {
	case "ws", "websocket":
		tr.Type = "ws"
		tr.Path = firstNonEmpty(vj.Path, "/")
		tr.Host = strings.TrimSpace(vj.Host)
		applyWSEarlyDataPath(&tr)
		if tr.Host != "" {
			tr.Headers = map[string]string{"Host": tr.Host}
		}
	case "grpc", "gun":
		tr.Type = "grpc"
		tr.ServiceName = normalizeGRPCServiceName(vj.Path)
	case "h2", "http":
		tr.Type = "http"
		tr.Path = firstNonEmpty(vj.Path, "/")
		tr.Host = strings.TrimSpace(vj.Host)
	case "httpupgrade":
		tr.Type = "httpupgrade"
		tr.Path = firstNonEmpty(vj.Path, "/")
		tr.Host = strings.TrimSpace(vj.Host)
	case "", "tcp":
		if strings.EqualFold(vj.Type, "http") {
			tr.Type = "http"
			tr.Path = firstNonEmpty(vj.Path, "/")
			tr.Host = strings.TrimSpace(vj.Host)
		}
	}

	return model.Node{
		Name:           firstNonEmpty(vj.PS, fragRemark),
		Protocol:       model.ProtoVMess,
		Server:         strings.Trim(strings.TrimSpace(vj.Add), "[]"),
		Port:           port,
		RawURI:         rawURI,
		UUID:           strings.TrimSpace(vj.ID),
		AlterID:        parseFlexInt(vj.Aid),
		Security:       scy,
		PacketEncoding: "xudp",
		TLS:            tlsCfg,
		Transport:      tr,
	}, nil
}

func parseVMessURI(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный VMess URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.Node{}, err
	}
	uuid := u.User.Username()
	if uuid == "" {
		return model.Node{}, fmt.Errorf("в VMess URI отсутствует UUID")
	}
	q := u.Query()
	return model.Node{
		Name:           decodeFragment(u.EscapedFragment()),
		Protocol:       model.ProtoVMess,
		Server:         host,
		Port:           port,
		RawURI:         rawURI,
		UUID:           uuid,
		Security:       firstNonEmpty(q.Get("encryption"), q.Get("scy"), "auto"),
		PacketEncoding: "xudp",
		TLS:            extractTLSFromQuery(q, host, false),
		Transport:      extractTransportFromQuery(q),
	}, nil
}

func decodeAnyBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func parseFlexPort(v interface{}) uint16 {
	n := parseFlexInt(v)
	if n <= 0 || n > 65535 {
		return 0
	}
	return uint16(n)
}

func parseFlexInt(v interface{}) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(val))
		return n
	default:
		return 0
	}
}
