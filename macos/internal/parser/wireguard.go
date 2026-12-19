package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"myvpn/internal/model"
)

func parseWireGuardURI(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный WireGuard URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 51820)
	if err != nil {
		return model.Node{}, err
	}

	q := u.Query()
	// u.User.Username() уже декодирован из percent-encoding пакетом net/url (сохраняя символ '+' в Base64 ключах!).
	privKey := strings.TrimSpace(u.User.Username())
	if privKey == "" {
		privKey = firstNonEmpty(q.Get("privatekey"), q.Get("private_key"))
	}
	pubKey := firstNonEmpty(q.Get("publickey"), q.Get("public_key"), q.Get("peer_public_key"))
	if privKey == "" || pubKey == "" {
		return model.Node{}, fmt.Errorf("в WireGuard URI отсутствуют ключи private/public")
	}

	addrs := normalizeWGAddresses(firstNonEmpty(q.Get("address"), q.Get("ip"), "10.0.0.2/32"))
	mtuVal, _ := strconv.ParseUint(q.Get("mtu"), 10, 32)

	return model.Node{
		Name:     decodeFragment(u.EscapedFragment()),
		Protocol: model.ProtoWireGuard,
		Server:   host,
		Port:     port,
		RawURI:   rawURI,
		WG: model.WireGuardSpecific{
			LocalAddresses: addrs,
			PrivateKey:     privKey,
			PeerPublicKey:  pubKey,
			PreSharedKey:   firstNonEmpty(q.Get("psk"), q.Get("presharedkey"), q.Get("pre_shared_key")),
			Reserved:       parseWGReserved(q.Get("reserved")),
			MTU:            uint32(mtuVal),
		},
	}, nil
}

func parseWireGuardConf(conf string) (model.Node, error) {
	var privKey, pubKey, psk, endpoint, addrStr string
	var mtu uint32
	var reserved []uint8
	section := ""

	for _, rawLine := range strings.Split(strings.ReplaceAll(conf, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := stripInlineConfComment(kv[1])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				privKey = val
			case "address":
				addrStr = val
			case "mtu":
				if m, err := strconv.ParseUint(val, 10, 32); err == nil {
					mtu = uint32(m)
				}
			case "jc":
				if isNonZeroAWGParam(val) {
					return model.Node{}, ErrAmneziaWGObfuscated
				}
			case "h1":
				if isCustomAWGHeader(val, "1") {
					return model.Node{}, ErrAmneziaWGObfuscated
				}
			case "h2":
				if isCustomAWGHeader(val, "2") {
					return model.Node{}, ErrAmneziaWGObfuscated
				}
			case "h3":
				if isCustomAWGHeader(val, "3") {
					return model.Node{}, ErrAmneziaWGObfuscated
				}
			case "h4":
				if isCustomAWGHeader(val, "4") {
					return model.Node{}, ErrAmneziaWGObfuscated
				}
			}
		case "peer":
			switch key {
			case "publickey":
				pubKey = val
			case "presharedkey":
				psk = val
			case "endpoint":
				endpoint = val
			case "reserved":
				reserved = parseWGReserved(val)
			}
		}
	}

	host, port, err := splitHostPort(endpoint, 51820)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный Endpoint в WireGuard конфиге: %w", err)
	}
	if privKey == "" || pubKey == "" {
		return model.Node{}, fmt.Errorf("в WireGuard конфиге не найдены PrivateKey / PublicKey")
	}

	return model.Node{
		Name:     fmt.Sprintf("WG-%s", host),
		Protocol: model.ProtoWireGuard,
		Server:   host,
		Port:     port,
		WG: model.WireGuardSpecific{
			LocalAddresses: normalizeWGAddresses(firstNonEmpty(addrStr, "10.0.0.2/32")),
			PrivateKey:     privKey,
			PeerPublicKey:  pubKey,
			PreSharedKey:   psk,
			Reserved:       reserved,
			MTU:            mtu,
		},
	}, nil
}

func stripInlineConfComment(raw string) string {
	s := strings.TrimSpace(raw)
	for i := 0; i < len(s); i++ {
		if (s[i] == '#' || s[i] == ';') && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func normalizeWGAddresses(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		addr := strings.TrimSpace(part)
		if addr == "" {
			continue
		}
		if !strings.Contains(addr, "/") {
			if strings.Contains(addr, ":") {
				addr += "/128"
			} else {
				addr += "/32"
			}
		}
		out = append(out, addr)
	}
	return out
}

func parseWGReserved(raw string) []uint8 {
	raw = strings.Trim(strings.TrimSpace(raw), "[]")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) != 3 {
		return nil
	}
	var res []uint8
	for _, p := range parts {
		v, err := strconv.ParseUint(strings.TrimSpace(p), 10, 8)
		if err != nil {
			return nil
		}
		res = append(res, uint8(v))
	}
	return res
}
