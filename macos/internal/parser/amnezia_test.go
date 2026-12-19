package parser

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"myvpn/internal/model"
)

func buildQCompressAmneziaLink(jsonBody string) string {
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(jsonBody))
	_ = zw.Close()

	var qbuf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(jsonBody)))
	_, _ = qbuf.Write(hdr[:])
	_, _ = qbuf.Write(zbuf.Bytes())

	return "vpn://" + base64.RawURLEncoding.EncodeToString(qbuf.Bytes())
}

func TestAmneziaVPNLinkUnpacksXrayRealityAndWireGuard(t *testing.T) {
	amzXrayJSON := `{
		"description": "NY Amnezia Server",
		"hostName": "198.51.100.77",
		"defaultContainer": "amnezia-xray",
		"containers": [
			{
				"container": "amnezia-xray",
				"xray": {
					"last_config": "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"198.51.100.77\",\"port\":443,\"users\":[{\"id\":\"00000000-0000-4000-8000-00000000071c\",\"flow\":\"xtls-rprx-vision\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"www.microsoft.com\",\"fingerprint\":\"chrome\",\"publicKey\":\"pbk_ny_123\",\"shortId\":\"abcd\"}}}]}"
				}
			}
		]
	}`
	vpnLink := buildQCompressAmneziaLink(amzXrayJSON)
	nodes, err := ParseContent(vpnLink)
	if err != nil {
		t.Fatalf("ParseContent(vpn:// xray) ошибка: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Protocol != model.ProtoVLESS || nodes[0].Server != "198.51.100.77" || nodes[0].Name != "NY Amnezia Server" {
		t.Fatalf("неверно извлечена нода из Amnezia vpn:// Xray: %+v", nodes)
	}

	amzWGJSON := `{
		"description": "NY WG Clean",
		"hostName": "198.51.100.88",
		"containers": [
			{
				"container": "amnezia-wireguard",
				"wireguard": {
					"last_config": "{\"config\":\"[Interface]\\nAddress = 10.8.1.2/32\\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\\nPrivateKey = +vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vo=\\n[Peer]\\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\\nEndpoint = 198.51.100.88:51820 # ny\\n\"}"
				}
			}
		]
	}`
	wgNodes, err := ParseContent(buildQCompressAmneziaLink(amzWGJSON))
	if err != nil {
		t.Fatalf("ParseContent(vpn:// wireguard) ошибка: %v", err)
	}
	if len(wgNodes) != 1 || wgNodes[0].Protocol != model.ProtoWireGuard || !strings.Contains(wgNodes[0].WG.PrivateKey, "+") {
		t.Fatalf("неверно извлечена нода из Amnezia vpn:// WG: %+v", wgNodes)
	}

	amzAWGJSON := `{
		"description": "NY AWG Obfuscated",
		"hostName": "198.51.100.99",
		"containers": [
			{
				"container": "amnezia-awg",
				"awg": {
					"Jc": "4",
					"H1": "12345678",
					"last_config": "{\"Jc\":\"4\",\"H1\":\"12345678\",\"config\":\"[Interface]\\nPrivateKey = abc=\\nJc = 4\\n[Peer]\\nPublicKey = def=\\nEndpoint = 198.51.100.99:55443\\n\"}"
				}
			}
		]
	}`
	_, err = ParseContent(buildQCompressAmneziaLink(amzAWGJSON))
	if !errors.Is(err, ErrAmneziaWGObfuscated) {
		t.Fatalf("ожидалась явная ошибка ErrAmneziaWGObfuscated для AWG Jc>0, получено: %v", err)
	}
}

func TestPlusSignPreservationAndEdgeCases(t *testing.T) {
	// 1. '+' в Base64 приватном ключе WireGuard URI и в фрагменте #NY+Fast
	wgURI := "wg://+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vo=@198.51.100.10:51820?publickey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=&address=10.0.0.2/32#NY+Fast%201"
	wgNode, err := ParseSingleURI(wgURI)
	if err != nil {
		t.Fatalf("ParseSingleURI(wg '+') ошибка: %v", err)
	}
	if wgNode.WG.PrivateKey != "+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vo=" {
		t.Fatalf("символ '+' в WG PrivateKey был повреждён: %q", wgNode.WG.PrivateKey)
	}
	if wgNode.Name != "NY+Fast 1" {
		t.Fatalf("символ '+' в названии сервера не должен превращаться в пробел: %q", wgNode.Name)
	}

	// 2. '+' в Base64 userinfo Shadowsocks (StdEncoding с '+')
	ssB64 := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p>w?+test123"))
	ssNode, err := ParseSingleURI("ss://" + ssB64 + "@198.51.100.11:8388#SS+NY")
	if err != nil {
		t.Fatalf("ParseSingleURI(ss '+') ошибка: %v", err)
	}
	if ssNode.Password != "p>w?+test123" || ssNode.Name != "SS+NY" {
		t.Fatalf("ошибка декодирования SS с '+': %+v", ssNode)
	}

	// 3. Диплинк подписки с '+' в query-параметре
	cleanURL, mode := NormalizeSubscriptionURL("happ://add/https://sub.example.com/api?token=abc+def&x=1")
	if mode != model.SubClientHapp || cleanURL != "https://sub.example.com/api?token=abc+def&x=1" {
		t.Fatalf("NormalizeSubscriptionURL повредил '+': %q", cleanURL)
	}

	// 4. VMess с #fragment, /ws?ed=2048 и Hysteria2 с obfs=none
	vmessB64 := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"","add":"vm.example.com","port":"443","id":"00000000-0000-4000-8000-00000000071c","net":"ws","path":"/ws?ed=2048","tls":"tls"}`))
	vmNode, err := ParseSingleURI("vmess://" + vmessB64 + "#VMess+Remark")
	if err != nil {
		t.Fatalf("ParseSingleURI(vmess#remark) ошибка: %v", err)
	}
	if vmNode.Name != "VMess+Remark" || vmNode.Transport.Path != "/ws" || vmNode.Transport.MaxEarlyData != 2048 {
		t.Fatalf("VMess #remark / ?ed=2048 распарсен неверно: %+v", vmNode)
	}

	hyNode, err := ParseSingleURI("hy2://secret@hy.example.com:443?obfs=none&sni=hy.example.com#Hy2")
	if err != nil {
		t.Fatalf("ParseSingleURI(hy2 obfs=none) ошибка: %v", err)
	}
	if hyNode.ObfsType != "" {
		t.Fatalf("obfs=none должен игнорироваться, получено %q", hyNode.ObfsType)
	}

	// 5. Пустой хост ':443' должен отклоняться
	if _, err := ParseSingleURI("vless://00000000-0000-4000-8000-00000000071c@:443?security=none"); err == nil {
		t.Fatal("ожидалась ошибка для пустого хоста ':443'")
	}
}
