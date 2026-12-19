package parser

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"myvpn/internal/model"
)

// ErrAmneziaWGObfuscated возвращается для ключей AmneziaWG с активной проприетарной обфускацией заголовков (Jc/H1..H4),
// которую стандартный протокол WireGuard в ядре sing-box не поддерживает без искажения рукопожатия.
var ErrAmneziaWGObfuscated = fmt.Errorf(
	"ключ использует проприетарную обфускацию AmneziaWG (Jc/H1..H4), несовместимую со стандартным WireGuard в sing-box — экспортируйте из Amnezia/сервера ключ Xray (VLESS Reality), Shadowsocks или обычный WireGuard",
)

type amneziaRoot struct {
	Description      string             `json:"description"`
	HostName         string             `json:"hostName"`
	DefaultContainer string             `json:"defaultContainer"`
	Containers       []amneziaContainer `json:"containers"`
}

type amneziaContainer struct {
	Container   string                 `json:"container"`
	Xray        *amneziaInnerLastCfg   `json:"xray"`
	WireGuard   *amneziaInnerLastCfg   `json:"wireguard"`
	Awg         *amneziaAwgCfg         `json:"awg"`
	Shadowsocks *amneziaInnerLastCfg   `json:"shadowsocks"`
	Cloak       map[string]interface{} `json:"cloak"`
	OpenVPN     map[string]interface{} `json:"openvpn"`
}

type amneziaInnerLastCfg struct {
	LastConfig string `json:"last_config"`
}

type amneziaAwgCfg struct {
	LastConfig string `json:"last_config"`
	Jc         string `json:"Jc"`
	H1         string `json:"H1"`
	H2         string `json:"H2"`
	H3         string `json:"H3"`
	H4         string `json:"H4"`
}

// parseAmneziaVPNURI распаковывает контейнер AmneziaVPN формата vpn://<base64url(qCompress_zlib_json)>.
// Поддерживает автоматическое извлечение Xray (VLESS Reality / VMess / Trojan / SS), стандартного WireGuard и Shadowsocks.
func parseAmneziaVPNURI(raw string) ([]model.Node, error) {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "awg://") {
		return nil, ErrAmneziaWGObfuscated
	}
	if !strings.HasPrefix(lower, "vpn://") {
		return nil, fmt.Errorf("некорректный префикс vpn://")
	}

	payload := strings.TrimSpace(s[len("vpn://"):])
	if idx := strings.Index(payload, "#"); idx != -1 {
		payload = strings.TrimSpace(payload[:idx])
	}
	if payload == "" {
		return nil, fmt.Errorf("пустой ключ vpn://")
	}

	rawBytes, ok := decodeAmneziaBase64(payload)
	if !ok || len(rawBytes) < 6 {
		return nil, fmt.Errorf("не удалось декодировать Base64 контейнера Amnezia vpn://")
	}

	jsonBytes, err := unpackAmneziaPayload(rawBytes)
	if err != nil {
		return nil, fmt.Errorf("не удалось распаковать контейнер Amnezia vpn://: %w", err)
	}

	var root amneziaRoot
	if err := json.Unmarshal(jsonBytes, &root); err != nil {
		return nil, fmt.Errorf("некорректный JSON внутри контейнера Amnezia vpn://: %w", err)
	}

	var nodes []model.Node
	var sawAWG, sawOpenVPN bool
	label := strings.TrimSpace(firstNonEmpty(root.Description, root.HostName))

	for _, c := range root.Containers {
		cName := strings.ToLower(strings.TrimSpace(c.Container))

		// 1. Xray (VLESS Reality / Shadowsocks / Trojan)
		if c.Xray != nil && strings.TrimSpace(c.Xray.LastConfig) != "" {
			if xNodes, matched, xErr := tryParseStructuredJSON(c.Xray.LastConfig); matched && xErr == nil && len(xNodes) > 0 {
				for i := range xNodes {
					if label != "" && (xNodes[i].Name == "" || xNodes[i].Name == "proxy" || strings.HasPrefix(xNodes[i].Name, "VLESS-")) {
						xNodes[i].Name = label
					}
				}
				nodes = append(nodes, xNodes...)
				continue
			}
		}

		// 2. Стандартный WireGuard
		if c.WireGuard != nil && strings.TrimSpace(c.WireGuard.LastConfig) != "" {
			if wgNode, wgErr := extractAmneziaWGConfig(c.WireGuard.LastConfig, root.HostName, label, false); wgErr == nil {
				nodes = append(nodes, wgNode)
				continue
			} else if wgErr == ErrAmneziaWGObfuscated {
				sawAWG = true
			}
		}

		// 3. Shadowsocks контейнер Amnezia
		if c.Shadowsocks != nil && strings.TrimSpace(c.Shadowsocks.LastConfig) != "" {
			if ssNode, ssErr := extractAmneziaSSConfig(c.Shadowsocks.LastConfig, root.HostName, label); ssErr == nil {
				nodes = append(nodes, ssNode)
				continue
			}
		}

		// 4. AmneziaWG (если Jc==0 и без кастомных H1..H4 — работает как чистый WireGuard; иначе сообщаем причину)
		if c.Awg != nil || strings.Contains(cName, "awg") {
			if c.Awg != nil && strings.TrimSpace(c.Awg.LastConfig) != "" {
				forceObf := isNonZeroAWGParam(c.Awg.Jc) || isCustomAWGHeader(c.Awg.H1, "1") || isCustomAWGHeader(c.Awg.H2, "2") || isCustomAWGHeader(c.Awg.H3, "3") || isCustomAWGHeader(c.Awg.H4, "4")
				if wgNode, wgErr := extractAmneziaWGConfig(c.Awg.LastConfig, root.HostName, label, forceObf); wgErr == nil {
					nodes = append(nodes, wgNode)
					continue
				}
			}
			sawAWG = true
		}

		if c.OpenVPN != nil || strings.Contains(cName, "openvpn") || strings.Contains(cName, "cloak") {
			sawOpenVPN = true
		}
	}

	if len(nodes) > 0 {
		return finalizeNodes(nodes), nil
	}
	if sawAWG {
		return nil, ErrAmneziaWGObfuscated
	}
	if sawOpenVPN {
		return nil, fmt.Errorf("контейнер Amnezia vpn:// содержит OpenVPN/Cloak — используйте OpenVPN Connect в режиме совместимости (Настройки -> OpenVPN) или экспортируйте ключ Xray VLESS Reality / WireGuard")
	}
	return nil, fmt.Errorf("в контейнере Amnezia vpn:// не найдено совместимых конфигураций Xray / WireGuard / Shadowsocks")
}

func decodeAmneziaBase64(s string) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(compact); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

func unpackAmneziaPayload(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return trimmed, nil
	}
	// Qt qCompress хранит первые 4 байта как Big-Endian uint32 размер распакованных данных, далее поток zlib (0x78 ...)
	candidates := [][]byte{raw}
	if len(raw) > 4 {
		uncompLen := binary.BigEndian.Uint32(raw[:4])
		if uncompLen > 0 && uncompLen <= 16*1024*1024 {
			candidates = append([][]byte{raw[4:]}, raw)
		} else {
			candidates = append(candidates, raw[4:])
		}
	}
	for _, cand := range candidates {
		zr, err := zlib.NewReader(bytes.NewReader(cand))
		if err != nil {
			continue
		}
		out, rErr := io.ReadAll(io.LimitReader(zr, 16*1024*1024))
		_ = zr.Close()
		if rErr == nil && len(bytes.TrimSpace(out)) > 0 {
			return bytes.TrimSpace(out), nil
		}
	}
	return nil, fmt.Errorf("некорректный сжатый блок qCompress/zlib")
}

func extractAmneziaWGConfig(lastCfg, fallbackHost, label string, forceObfuscated bool) (model.Node, error) {
	if forceObfuscated {
		return model.Node{}, ErrAmneziaWGObfuscated
	}
	trimmed := strings.TrimSpace(lastCfg)
	var confText string
	if strings.HasPrefix(trimmed, "{") {
		var inner struct {
			Config string `json:"config"`
			Jc     any    `json:"Jc"`
			H1     any    `json:"H1"`
			H2     any    `json:"H2"`
			H3     any    `json:"H3"`
			H4     any    `json:"H4"`
		}
		if err := json.Unmarshal([]byte(trimmed), &inner); err == nil {
			if isNonZeroAWGParam(fmt.Sprint(inner.Jc)) ||
				isCustomAWGHeader(fmt.Sprint(inner.H1), "1") ||
				isCustomAWGHeader(fmt.Sprint(inner.H2), "2") ||
				isCustomAWGHeader(fmt.Sprint(inner.H3), "3") ||
				isCustomAWGHeader(fmt.Sprint(inner.H4), "4") {
				return model.Node{}, ErrAmneziaWGObfuscated
			}
			confText = strings.TrimSpace(inner.Config)
		}
	} else {
		confText = trimmed
	}

	if confText == "" {
		return model.Node{}, fmt.Errorf("пустой конфиг WireGuard в Amnezia")
	}
	confText = strings.ReplaceAll(confText, "$PRIMARY_DNS", "1.1.1.1")
	confText = strings.ReplaceAll(confText, "$SECONDARY_DNS", "8.8.8.8")

	node, err := parseWireGuardConf(confText)
	if err != nil {
		return model.Node{}, err
	}
	if node.Server == "" && fallbackHost != "" {
		node.Server = fallbackHost
	}
	if label != "" {
		node.Name = label
	}
	return node, nil
}

func extractAmneziaSSConfig(lastCfg, fallbackHost, label string) (model.Node, error) {
	var ss struct {
		Server     string      `json:"server"`
		ServerPort interface{} `json:"server_port"`
		LocalPort  interface{} `json:"local_port"`
		Password   string      `json:"password"`
		Method     string      `json:"method"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(lastCfg)), &ss); err != nil {
		return model.Node{}, err
	}
	host := strings.TrimSpace(firstNonEmpty(ss.Server, fallbackHost))
	port := parseFlexPort(ss.ServerPort)
	if host == "" || port == 0 || ss.Password == "" {
		return model.Node{}, fmt.Errorf("неполный конфиг Shadowsocks в Amnezia")
	}
	return model.Node{
		Name:     firstNonEmpty(label, fmt.Sprintf("SS-%s", host)),
		Protocol: model.ProtoShadowsocks,
		Server:   host,
		Port:     port,
		Method:   firstNonEmpty(ss.Method, "chacha20-ietf-poly1305"),
		Password: ss.Password,
	}, nil
}

func isNonZeroAWGParam(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" || v == "<nil>" || v == "0" {
		return false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return true
	}
	return n > 0
}

func isCustomAWGHeader(val, stdVal string) bool {
	v := strings.TrimSpace(val)
	if v == "" || v == "<nil>" || v == "0" || v == stdVal {
		return false
	}
	return true
}
