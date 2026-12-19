package parser

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"myvpn/internal/model"
)

func TestParseAllProtocolsAndBase64Subscription(t *testing.T) {
	vmessPayload := base64.StdEncoding.EncodeToString([]byte(`{
		"v":"2","ps":"DE-VMess","add":"de1.example.com","port":"443",
		"id":"00000000-0000-4000-8000-00000000071c","aid":"0","scy":"auto",
		"net":"ws","type":"none","host":"cdn.example.com","path":"/ws?ed=2048","tls":"tls","sni":"cdn.example.com"
	}`))

	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:my-secret-pass"))

	rawLinks := "" +
		"vless://00000000-0000-4000-8000-000000000d1c@nl.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&sid=1a2b3c4d&type=tcp#NL%20Reality\n" +
		"vmess://" + vmessPayload + "\n" +
		"trojan://tr-pass-123@fi.example.com:8443?security=tls&sni=fi.example.com&type=grpc&serviceName=grpc-svc#FI%20Trojan\n" +
		"ss://" + ssUser + "@sg.example.com:8388#SG%20Shadowsocks\n" +
		"hy2://hy2pass@us.example.com:443?sni=us.example.com&obfs=salamander&obfs-password=obfspw#US%20Hysteria2\n" +
		"tuic://00000000-0000-4000-8000-00000000071c:tuicpass@jp.example.com:443?congestion_control=bbr&alpn=h3&sni=jp.example.com#JP%20TUIC\n" +
		"wg://+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vr6+vo=@198.51.100.10:51820?address=10.66.66.2/32&publickey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=&reserved=1,2,3&mtu=1400#WG%20Node\n"

	b64Sub := base64.StdEncoding.EncodeToString([]byte(rawLinks))
	nodes, err := ParseContent(b64Sub)
	if err != nil {
		t.Fatalf("ParseContent вернул ошибку: %v", err)
	}
	if len(nodes) != 7 {
		t.Fatalf("ожидалось 7 нод, получено %d", len(nodes))
	}

	if nodes[0].Protocol != model.ProtoVLESS || !nodes[0].TLS.RealityEnabled || nodes[0].TLS.RealityShortID != "1a2b3c4d" {
		t.Errorf("VLESS Reality распарсен неверно: %+v", nodes[0])
	}
	if nodes[1].Protocol != model.ProtoVMess || nodes[1].Transport.Type != "ws" {
		t.Errorf("VMess WS распарсен неверно: %+v", nodes[1])
	}
	if nodes[2].Protocol != model.ProtoTrojan || nodes[2].Transport.Type != "grpc" {
		t.Errorf("Trojan gRPC распарсен неверно: %+v", nodes[2])
	}
	if nodes[3].Protocol != model.ProtoShadowsocks || nodes[3].Method != "aes-256-gcm" {
		t.Errorf("Shadowsocks распарсен неверно: %+v", nodes[3])
	}
	if nodes[4].Protocol != model.ProtoHysteria2 || nodes[4].ObfsType != "salamander" {
		t.Errorf("Hysteria2 распарсен неверно: %+v", nodes[4])
	}
	if nodes[5].Protocol != model.ProtoTUIC || nodes[5].CongestionCtrl != "bbr" {
		t.Errorf("TUIC распарсен неверно: %+v", nodes[5])
	}
	if nodes[6].Protocol != model.ProtoWireGuard || len(nodes[6].WG.Reserved) != 3 {
		t.Errorf("WireGuard распарсен неверно: %+v", nodes[6])
	}
}

func TestDuplicateNodeNamesGetUniqueTags(t *testing.T) {
	input := "ss://YWVzLTI1Ni1nY206cGFzcw@192.0.2.10:8388#SameName\nss://YWVzLTI1Ni1nY206cGFzcw@192.0.2.11:8388#SameName"
	nodes, err := ParseContent(input)
	if err != nil {
		t.Fatalf("ошибка парсинга: %v", err)
	}
	if nodes[0].Tag == nodes[1].Tag {
		t.Fatalf("теги дубликатов должны отличаться: %s vs %s", nodes[0].Tag, nodes[1].Tag)
	}
}

func TestDefaultDeviceHWIDMatchesRemnawaveRegex(t *testing.T) {
	hwid := DefaultDeviceHWID()
	re := regexp.MustCompile(`^[a-zA-Z0-9=-]{10,64}$`)
	if !re.MatchString(hwid) {
		t.Fatalf("HWID %q не соответствует формату Remnawave", hwid)
	}
	if hwid != DefaultDeviceHWID() {
		t.Fatal("DefaultDeviceHWID должен быть детерминированным на одной машине")
	}
}

func TestHappAutoFallbackBypassesAppNotSupportedAndParsesXrayJSON(t *testing.T) {
	hwidRe := regexp.MustCompile(`^[a-zA-Z0-9=-]{10,64}$`)
	stubB64 := base64.StdEncoding.EncodeToString([]byte(
		"vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?security=none&type=tcp#App%20not%20supported",
	))
	xrayJSONResponse := `[
		{
			"remarks": "NL LastSeen Reality",
			"outbounds": [
				{
					"tag": "proxy",
					"protocol": "vless",
					"settings": {
						"vnext": [
							{
								"address": "nl1.lastseen.example",
								"port": 443,
								"users": [
									{
										"id": "00000000-0000-4000-8000-00000000071c",
										"flow": "xtls-rprx-vision",
										"encryption": "none"
									}
								]
							}
						]
					},
					"streamSettings": {
						"network": "tcp",
						"security": "reality",
						"realitySettings": {
							"serverName": "www.cloudflare.com",
							"fingerprint": "chrome",
							"publicKey": "pubkey12345",
							"shortId": "abcd12"
						}
					}
				},
				{ "tag": "direct", "protocol": "freedom" }
			]
		}
	]`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := strings.ToLower(r.Header.Get("User-Agent"))
		hwid := r.Header.Get("x-hwid")
		devOS := r.Header.Get("x-device-os")
		if !hwidRe.MatchString(hwid) || devOS != "Windows" {
			_, _ = w.Write([]byte(stubB64))
			return
		}
		if !strings.HasPrefix(ua, "happ/") {
			// Имитация панели Remnawave с фильтром под Happ: отдаём заглушку App not supported на HiddifyNext
			_, _ = w.Write([]byte(stubB64))
			return
		}
		w.Header().Set("Profile-Title", "LastSeen")
		_, _ = w.Write([]byte(xrayJSONResponse))
	}))
	defer srv.Close()

	res, err := FetchSubscriptionWithOptions(context.Background(), "happ://add/"+srv.URL, FetchOptions{
		ClientMode: model.SubClientAuto,
	})
	if err != nil {
		t.Fatalf("FetchSubscriptionWithOptions вернул ошибку: %v", err)
	}
	if res.ResolvedClient != "happ" {
		t.Fatalf("ожидался ResolvedClient=happ, получено %q", res.ResolvedClient)
	}
	if len(res.Nodes) != 1 || res.Nodes[0].Server != "nl1.lastseen.example" || !res.Nodes[0].TLS.RealityEnabled {
		t.Fatalf("неверно распарсен XRAY_JSON ответ Happ: %+v", res.Nodes)
	}

	// Проверяем также без happ://add/ префикса (обычный https:// URL, где первой попыткой идёт HiddifyNext)
	res2, err := FetchSubscriptionWithOptions(context.Background(), srv.URL, FetchOptions{
		ClientMode: model.SubClientAuto,
	})
	if err != nil {
		t.Fatalf("авто-фоллбэк с HiddifyNext на Happ завершился ошибкой: %v", err)
	}
	if res2.ResolvedClient != "happ" || len(res2.Nodes) != 1 || res2.Nodes[0].Name != "NL LastSeen Reality" {
		t.Fatalf("авто-фоллбэк должен был переключиться на Happ и получить реальную ноду: %+v", res2)
	}
}

func TestParseSingBoxJSONSubscription(t *testing.T) {
	sbJSON := `{
		"outbounds": [
			{"type": "selector", "tag": "select", "outbounds": ["DE-VLESS"]},
			{
				"type": "vless",
				"tag": "DE-VLESS",
				"server": "de.example.org",
				"server_port": 443,
				"uuid": "00000000-0000-4000-8000-000000000d1c",
				"flow": "xtls-rprx-vision",
				"tls": {
					"enabled": true,
					"server_name": "www.google.com",
					"utls": {"enabled": true, "fingerprint": "chrome"},
					"reality": {"enabled": true, "public_key": "pk1", "short_id": "0102"}
				}
			},
			{"type": "direct", "tag": "direct"}
		]
	}`
	nodes, err := ParseContent(sbJSON)
	if err != nil {
		t.Fatalf("ParseContent(sing-box JSON) ошибка: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Name != "DE-VLESS" || nodes[0].TLS.RealityPubKey != "pk1" {
		t.Fatalf("неверный результат парсинга sing-box JSON: %+v", nodes)
	}
}

func TestVLESSGRPCStripsFlowAndXrayJSONSkipsXHTTPAndBalancers(t *testing.T) {
	uri := "vless://00000000-0000-4000-8000-000000000d1c@pl.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=pubkey1&sid=1a2b&type=grpc&serviceName=%2Fmygrpc%7CTunMulti#Poland%20%28%D0%BE%D0%B1%D1%85%D0%BE%D0%B4%202%20gRpc%29"
	node, err := ParseSingleURI(uri)
	if err != nil {
		t.Fatalf("ParseSingleURI(gRPC) ошибка: %v", err)
	}
	if node.Flow != "" {
		t.Fatalf("flow на gRPC должен очищаться, получено %q", node.Flow)
	}
	if node.Transport.Type != "grpc" || node.Transport.ServiceName != "mygrpc" {
		t.Fatalf("неверно нормализован gRPC транспорт: %+v", node.Transport)
	}

	mixedXrayJSON := `[
		{
			"remarks": "TR XHTTP Only",
			"outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "tr.example", "port": 443, "users": [{"id": "u1"}]}]}, "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": {"serverName": "a.com", "password": "pbk"}}}]
		},
		{
			"remarks": "DE gRPC #1",
			"outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "de1.example", "port": 443, "users": [{"id": "u1", "flow": "xtls-rprx-vision"}]}]}, "streamSettings": {"network": "grpc", "security": "reality", "grpcSettings": {"serviceName": "/svc1"}, "realitySettings": {"serverName": "b.com", "password": "pbk2"}}}]
		},
		{
			"remarks": "DE #AUTO",
			"routing": {"balancers": [{"tag": "bal"}]},
			"outbounds": [
				{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "de1.example", "port": 443, "users": [{"id": "u1"}]}]}, "streamSettings": {"network": "grpc", "security": "reality", "grpcSettings": {"serviceName": "/svc1"}, "realitySettings": {"serverName": "b.com", "password": "pbk2"}}}
			]
		}
	]`
	parsed, err := ParseContent(mixedXrayJSON)
	if err != nil {
		t.Fatalf("ParseContent(mixedXrayJSON) ошибка: %v", err)
	}
	if len(parsed) != 1 || parsed[0].Name != "DE gRPC #1" || parsed[0].Flow != "" || parsed[0].TLS.RealityPubKey != "pbk2" {
		t.Fatalf("ожидалась ровно 1 чистая gRPC нода без XHTTP и #AUTO дублей, получено: %+v", parsed)
	}

	// Проверка гибридной подписки (строки vless:// + однострочный Xray JSON в конце)
	hybridRaw := uri + "\n" + `{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"test.example.org","port":7443,"password":"pw1"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"sni.example","fingerprint":"firefox"}}}],"remarks":"TR Hybrid"}`
	hybridNodes, err := ParseContent(base64.StdEncoding.EncodeToString([]byte(hybridRaw)))
	if err != nil {
		t.Fatalf("ParseContent(hybrid) ошибка: %v", err)
	}
	if len(hybridNodes) != 2 || hybridNodes[1].Name != "TR Hybrid" {
		t.Fatalf("ожидалось 2 узла из гибридной подписки, получено: %+v", hybridNodes)
	}
}
