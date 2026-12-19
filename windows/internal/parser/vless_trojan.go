package parser

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"myvpn/internal/model"
)

func parseVLESS(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный VLESS URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.Node{}, err
	}
	uuid := u.User.Username()
	if uuid == "" {
		return model.Node{}, fmt.Errorf("в VLESS отсутствует UUID")
	}

	q := u.Query()
	if isUnsupportedV2RayNet(firstNonEmpty(q.Get("type"), q.Get("net"))) {
		return model.Node{}, fmt.Errorf("транспорт XHTTP/mKCP не поддерживается ядром sing-box")
	}
	tr := extractTransportFromQuery(q)
	flow := strings.TrimSpace(q.Get("flow"))
	// XTLS Vision работает только поверх чистого TCP; на gRPC/WS/HTTP панельные ссылки иногда оставляют flow по ошибке
	if tr.Type != "" {
		flow = ""
	}
	node := model.Node{
		Name:           decodeFragment(u.EscapedFragment()),
		Protocol:       model.ProtoVLESS,
		Server:         host,
		Port:           port,
		RawURI:         rawURI,
		UUID:           uuid,
		Flow:           flow,
		PacketEncoding: firstNonEmpty(q.Get("packetEncoding"), q.Get("packet_encoding"), "xudp"),
		TLS:            extractTLSFromQuery(q, host, false),
		Transport:      tr,
	}
	return node, nil
}

func parseTrojan(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный Trojan URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.Node{}, err
	}
	password := u.User.Username()
	if p, ok := u.User.Password(); ok && p != "" {
		password = password + ":" + p
	}
	if password == "" {
		return model.Node{}, fmt.Errorf("в Trojan отсутствует пароль")
	}

	q := u.Query()
	node := model.Node{
		Name:      decodeFragment(u.EscapedFragment()),
		Protocol:  model.ProtoTrojan,
		Server:    host,
		Port:      port,
		RawURI:    rawURI,
		Password:  password,
		TLS:       extractTLSFromQuery(q, host, true),
		Transport: extractTransportFromQuery(q),
	}
	return node, nil
}

func extractTLSFromQuery(q url.Values, fallbackHost string, defaultTLS bool) model.TLSConfig {
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	var tlsCfg model.TLSConfig

	switch sec {
	case "reality":
		tlsCfg.Enabled = true
		tlsCfg.RealityEnabled = true
		tlsCfg.RealityPubKey = firstNonEmpty(q.Get("pbk"), q.Get("publicKey"))
		tlsCfg.RealityShortID = firstNonEmpty(q.Get("sid"), q.Get("shortId"))
	case "tls", "xtls":
		tlsCfg.Enabled = true
	case "none", "":
		tlsCfg.Enabled = defaultTLS && sec != "none"
	}

	if !tlsCfg.Enabled {
		return tlsCfg
	}

	tlsCfg.ServerName = firstNonEmpty(q.Get("sni"), q.Get("peer"), q.Get("host"), fallbackHost)
	tlsCfg.UTLSFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	if tlsCfg.RealityEnabled && tlsCfg.UTLSFingerprint == "" {
		tlsCfg.UTLSFingerprint = "chrome"
	}

	insecureVal := strings.ToLower(firstNonEmpty(q.Get("allowInsecure"), q.Get("insecure")))
	tlsCfg.Insecure = insecureVal == "1" || insecureVal == "true"

	if alpnStr := strings.TrimSpace(q.Get("alpn")); alpnStr != "" {
		for _, item := range strings.Split(alpnStr, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				tlsCfg.ALPN = append(tlsCfg.ALPN, trimmed)
			}
		}
	}
	return tlsCfg
}

func extractTransportFromQuery(q url.Values) model.TransportConfig {
	netType := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("type"), q.Get("net"))))
	var tr model.TransportConfig

	switch netType {
	case "", "tcp", "raw":
		if strings.ToLower(q.Get("headerType")) == "http" {
			tr.Type = "http"
			tr.Path = firstNonEmpty(q.Get("path"), "/")
			tr.Host = q.Get("host")
		}
	case "ws", "websocket":
		tr.Type = "ws"
		tr.Path = firstNonEmpty(q.Get("path"), "/")
		tr.Host = q.Get("host")
		applyWSEarlyDataPath(&tr)
	case "grpc", "gun":
		tr.Type = "grpc"
		tr.ServiceName = normalizeGRPCServiceName(firstNonEmpty(
			q.Get("serviceName"),
			q.Get("service_name"),
			q.Get("grpc-service-name"),
			q.Get("path"),
		))
	case "http", "h2":
		tr.Type = "http"
		tr.Path = firstNonEmpty(q.Get("path"), "/")
		tr.Host = q.Get("host")
	case "httpupgrade":
		tr.Type = "httpupgrade"
		tr.Path = firstNonEmpty(q.Get("path"), "/")
		tr.Host = q.Get("host")
	}

	if tr.Host != "" && tr.Type == "ws" {
		tr.Headers = map[string]string{"Host": tr.Host}
	}
	return tr
}

func applyWSEarlyDataPath(tr *model.TransportConfig) {
	if tr == nil || tr.Type != "ws" {
		return
	}
	if idx := strings.Index(tr.Path, "?ed="); idx != -1 {
		edPart := tr.Path[idx+4:]
		if amp := strings.IndexByte(edPart, '&'); amp != -1 {
			edPart = edPart[:amp]
		}
		if ed, err := strconv.Atoi(strings.TrimSpace(edPart)); err == nil && ed > 0 {
			tr.MaxEarlyData = ed
			tr.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			tr.Path = tr.Path[:idx]
			if tr.Path == "" {
				tr.Path = "/"
			}
		}
	}
}

func splitHostPort(hostPort string, defaultPort uint16) (string, uint16, error) {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return "", 0, fmt.Errorf("пустой адрес сервера")
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		cleanH := strings.TrimSpace(strings.Trim(h, "[]"))
		if cleanH == "" {
			return "", 0, fmt.Errorf("пустой хост в адресе %s", hostPort)
		}
		p, err := strconv.ParseUint(pStr, 10, 16)
		if err != nil || p == 0 {
			return "", 0, fmt.Errorf("некорректный порт: %s", pStr)
		}
		return cleanH, uint16(p), nil
	}
	if strings.HasPrefix(hostPort, "[") && strings.HasSuffix(hostPort, "]") {
		cleanH := strings.TrimSpace(strings.Trim(hostPort, "[]"))
		if cleanH == "" {
			return "", 0, fmt.Errorf("пустой IPv6 адрес")
		}
		return cleanH, defaultPort, nil
	}
	if strings.Contains(hostPort, ":") {
		if net.ParseIP(hostPort) != nil {
			return hostPort, defaultPort, nil
		}
		return "", 0, fmt.Errorf("некорректный адрес хост:порт: %s", hostPort)
	}
	cleanH := strings.TrimSpace(strings.Trim(hostPort, "[]"))
	if cleanH == "" {
		return "", 0, fmt.Errorf("пустой адрес сервера")
	}
	return cleanH, defaultPort, nil
}

func decodeFragment(escapedFrag string) string {
	if escapedFrag == "" {
		return ""
	}
	// Используем PathUnescape вместо QueryUnescape, чтобы символ '+' в названии сервера ('NY+1') НЕ превращался в пробел!
	if unescaped, err := url.PathUnescape(escapedFrag); err == nil {
		return strings.TrimSpace(unescaped)
	}
	return strings.TrimSpace(escapedFrag)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func isUnsupportedV2RayNet(netType string) bool {
	switch strings.ToLower(strings.TrimSpace(netType)) {
	case "xhttp", "splithttp", "kcp", "mkcp", "xdrive":
		return true
	default:
		return false
	}
}

// normalizeGRPCServiceName очищает serviceName от ведущего '/' и Xray-суффикса '|TunMulti',
// чтобы официальный sing-box формировал валидный HTTP/2 путь '/<service>/Tun'.
func normalizeGRPCServiceName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if unescaped, err := url.PathUnescape(s); err == nil && unescaped != "" {
		s = unescaped
	}
	if idx := strings.Index(s, "|"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "/")
	s = strings.TrimSuffix(s, "/Tun")
	return strings.TrimSpace(s)
}
