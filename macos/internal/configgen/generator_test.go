package configgen

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"myvpn/internal/model"
)

// Only for offline validation. Key fields encode repeated test bytes.
func sampleNodes() []model.Node {
	return []model.Node{
		{
			ID:             "n1",
			Tag:            "Demo VLESS Reality",
			Name:           "Demo VLESS Reality",
			Protocol:       model.ProtoVLESS,
			Server:         "node.example.com",
			Port:           443,
			UUID:           "00000000-0000-4000-8000-000000000d1c",
			Flow:           "xtls-rprx-vision",
			PacketEncoding: "xudp",
			TLS: model.TLSConfig{
				Enabled:         true,
				ServerName:      "www.microsoft.com",
				UTLSFingerprint: "chrome",
				RealityEnabled:  true,
				RealityPubKey:   "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM",
				RealityShortID:  "01020304",
			},
		},
		{
			ID:           "n2",
			Tag:          "US Hysteria2",
			Name:         "US Hysteria2",
			Protocol:     model.ProtoHysteria2,
			Server:       "us.example.com",
			Port:         443,
			Password:     "hy2-secret",
			ObfsType:     "salamander",
			ObfsPassword: "salamander-secret",
			TLS: model.TLSConfig{
				Enabled:    true,
				ServerName: "us.example.com",
			},
		},
		{
			ID:       "n3",
			Tag:      "WG Endpoint",
			Name:     "WG Endpoint",
			Protocol: model.ProtoWireGuard,
			Server:   "198.51.100.10",
			Port:     51820,
			WG: model.WireGuardSpecific{
				LocalAddresses: []string{"10.66.66.2/32"},
				PrivateKey:     "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
				PeerPublicKey:  "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
				MTU:            1400,
			},
		},
	}
}

func findSingBoxForCheck() string {
	candidates := []string{
		filepath.Join("..", "..", "bin", "sing-box"),
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates,
			filepath.Join("..", "..", "bin", "sing-box.exe"),
			filepath.Join("..", "..", "..", "my-vpn", "bin", "sing-box.exe"),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func validateWithSingBoxBinary(t *testing.T, configBytes []byte) {
	t.Helper()
	binPath := findSingBoxForCheck()
	if binPath == "" {
		t.Skip("бинарник sing-box не найден для оффлайн-валидации конфига")
	}

	tmpFile := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(tmpFile, configBytes, 0o600); err != nil {
		t.Fatalf("не удалось записать временный конфиг: %v", err)
	}

	cmd := exec.Command(binPath, "check", "-c", tmpFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check завершился с ошибкой: %v\nВывод:\n%s\nКонфиг:\n%s", err, string(out), string(configBytes))
	}
	if strings.Contains(string(out), "deprecated") {
		t.Fatalf("обнаружено предупреждение об устаревших полях sing-box:\n%s", string(out))
	}
}

func TestDarwinTunNameSanitization(t *testing.T) {
	if got := SanitizeDarwinTunName("myvpn-tun"); got != "" {
		t.Fatalf("ожидался сброс недопустимого на macOS имени myvpn-tun в пустую строку, получено %q", got)
	}
	if got := SanitizeDarwinTunName("utun9"); got != "utun9" {
		t.Fatalf("ожидалось сохранение utun9, получено %q", got)
	}

	settings := model.DefaultSettings()
	settings.TunName = "myvpn-tun"
	data, err := BuildJSON(BuildInput{
		Settings:        settings,
		Nodes:           sampleNodes(),
		SelectedNodeTag: "Demo VLESS Reality",
	})
	if err != nil {
		t.Fatalf("BuildJSON: %v", err)
	}
	if strings.Contains(string(data), "myvpn-tun") {
		t.Fatalf("недопустимое для Darwin имя myvpn-tun попало в JSON:\n%s", string(data))
	}
	validateWithSingBoxBinary(t, data)
}

func TestYandexTelemostWebRTCAllowedWhileVPNWebRTCBlocked(t *testing.T) {
	// Check the interaction between direct routes, WebRTC blocking and per-app exclusions.
	// 1) Яндекс.Телемост (.ru / yandex.net / AS13238) обязан уходить в direct РАНЬШЕ блокировки STUN!
	// 2) Блокировка STUN обязана оставаться АКТИВНОЙ для всего проксируемого трафика (Stripe / банки / AI), даже при включённом PerApp Blacklist!
	// 3) Блокировка STUN обязана стоять РАНЬШЕ BypassLAN, чтобы зарубежный сайт не узнал локальный IP MacBook через STUN.
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.BlockWebRTC = true
	settings.BypassLAN = true
	settings.PerApp.Mode = model.PerAppBlacklist
	settings.PerApp.Targets = []model.AppTargetRule{
		{ID: "tm", Enabled: true, Kind: "app", Name: "Yandex Telemost", Value: "/Applications/Yandex Telemost.app"},
	}

	data, err := BuildJSON(BuildInput{
		Settings:        settings,
		Nodes:           sampleNodes(),
		SelectedNodeTag: "Demo VLESS Reality",
	})
	if err != nil {
		t.Fatalf("BuildJSON: %v", err)
	}
	jsonStr := string(data)

	telemostAppIdx := strings.Index(jsonStr, `Yandex Telemost\\.app/`)
	yandexDomainIdx := strings.Index(jsonStr, `"yandex.net"`)
	yandexCIDRIdx := strings.Index(jsonStr, `"77.88.0.0/18"`)
	stunIdx := strings.Index(jsonStr, `"stun"`)
	lanIdx := strings.LastIndex(jsonStr, `"ip_is_private": true`)

	if telemostAppIdx < 0 {
		t.Fatalf("не сгенерировался macOS regex для .app бандла:\n%s", jsonStr)
	}
	if stunIdx < 0 {
		t.Fatalf("блокировка STUN пропала при активном PerApp Blacklist (уязвимость утечки WebRTC для банков/карт!):\n%s", jsonStr)
	}
	if telemostAppIdx > stunIdx || yandexDomainIdx > stunIdx || yandexCIDRIdx > stunIdx {
		t.Fatalf("правила Яндекс.Телемоста (.app, yandex.net, подсети Яндекса) обязаны стоять РАНЬШЕ блокировки STUN:\n%s", jsonStr)
	}
	if lanIdx > 0 && stunIdx > lanIdx {
		t.Fatalf("блокировка STUN должна стоять РАНЬШЕ IPv4 BypassLAN:\n%s", jsonStr)
	}

	validateWithSingBoxBinary(t, data)
}

func TestWhitelistBlocksSTUNForProxiedBrowserButAllowsYandexDirect(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.BlockWebRTC = true
	settings.PerApp.Mode = model.PerAppWhitelist
	settings.PerApp.Targets = []model.AppTargetRule{
		{ID: "ch", Enabled: true, Kind: "app", Name: "Google Chrome", Value: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
	}

	data, err := BuildJSON(BuildInput{
		Settings: settings,
		Nodes:    sampleNodes(),
	})
	if err != nil {
		t.Fatalf("BuildJSON: %v", err)
	}
	jsonStr := string(data)

	// Путь к внутреннему бинарнику внутри .app должен автоматически обобщаться до корня .app бандла (чтобы покрыть Chrome Helper!)
	if !strings.Contains(jsonStr, `Google Chrome\\.app/`) {
		t.Fatalf("путь внутри .app не обобщился до всего бандла Google Chrome.app:\n%s", jsonStr)
	}
	yandexIdx := strings.Index(jsonStr, "77.88.0.0/18")
	stunIdx := strings.Index(jsonStr, `"stun"`)
	proxyIdx := strings.LastIndex(jsonStr, `"outbound": "proxy-select"`)
	if yandexIdx < 0 || stunIdx < 0 || proxyIdx < 0 {
		t.Fatalf("отсутствует одно из ключевых правил (yandex=%d, stun=%d, proxy=%d):\n%s", yandexIdx, stunIdx, proxyIdx, jsonStr)
	}
	if !(yandexIdx < stunIdx && stunIdx < proxyIdx) {
		t.Fatalf("нарушен порядок правил в Whitelist (ожидалось Yandex Direct < Chrome STUN Reject < Chrome Proxy):\n%s", jsonStr)
	}
	validateWithSingBoxBinary(t, data)
}

func TestOpenVPNUtunAndAIProtectionPassesSingBoxCheck(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.BlockForeignRuMirrors = true
	settings.OpenVPN.Enabled = true
	settings.OpenVPN.CustomDomains = []string{"git.office.example.org"}

	ovpnMock := &OpenVPNRuntimeState{
		AdapterUp:     true,
		InterfaceName: "utun4",
		RoutesCIDR:    []string{"10.42.0.0/16", "172.28.64.0/24"},
		DNSServers:    []string{"10.99.0.1"},
		DNSSuffixes:   []string{".corp.local"},
		ServerIP:      "203.0.113.55",
	}

	data, err := BuildJSON(BuildInput{
		Settings:     settings,
		Nodes:        sampleNodes(),
		OpenVPNState: ovpnMock,
	})
	if err != nil {
		t.Fatalf("BuildJSON: %v", err)
	}
	jsonStr := string(data)
	if !strings.Contains(jsonStr, `"bind_interface": "utun4"`) {
		t.Fatalf("отсутствует bind_interface utun4:\n%s", jsonStr)
	}
	if !strings.Contains(jsonStr, "google.ru") || !strings.Contains(jsonStr, "openai.ru") {
		t.Fatalf("отсутствует защита Gemini/OpenAI от .ru зеркал:\n%s", jsonStr)
	}
	// Проверяем, что localhost защищён от захвата регуляркой ^[^.]+$ в корпоративный OpenVPN (важно для OAuth-коллбэков Codex/Cursor/Claude!)
	localhostIdx := strings.Index(jsonStr, `"localhost"`)
	singleLabelRegexIdx := strings.Index(jsonStr, `"^[^.]+$"`)
	if localhostIdx < 0 || singleLabelRegexIdx < 0 || localhostIdx > singleLabelRegexIdx {
		t.Fatalf("правило защиты localhost должно стоять РАНЬШЕ корпоративного ^[^.]+$ OpenVPN:\n%s", jsonStr)
	}
	validateWithSingBoxBinary(t, data)
}
