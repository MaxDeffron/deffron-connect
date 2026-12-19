package configgen

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"myvpn/internal/model"
)

// Only for offline validation. Key fields encode repeated test bytes.
func sampleNodes() []model.Node {
	return []model.Node{
		{
			ID:             "n1",
			Tag:            "NL VLESS Reality",
			Name:           "NL VLESS Reality",
			Protocol:       model.ProtoVLESS,
			Server:         "nl.example.com",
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

// Temporary sharing violations affect native test launches as well as the
// shipped checker. Do not retry a config rejection or mask deprecations.
func launchTestCore(ctx context.Context, run func() error) error {
	for {
		err := run()
		var launch *os.PathError
		if runtime.GOOS != "windows" || !errors.As(err, &launch) || launch.Op != "fork/exec" || !errors.Is(launch.Err, syscall.Errno(32)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func validateWithSingBoxBinary(t *testing.T, configBytes []byte) {
	t.Helper()
	binPath := filepath.Join("..", "..", "bin", "sing-box.exe")
	if _, err := os.Stat(binPath); err != nil {
		t.Skipf("sing-box.exe не найден по пути %s: %v", binPath, err)
	}

	tmpFile := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(tmpFile, configBytes, 0o600); err != nil {
		t.Fatalf("не удалось записать временный конфиг: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var out []byte
	err := launchTestCore(ctx, func() error {
		cmd := exec.CommandContext(ctx, binPath, "check", "-c", tmpFile)
		var runErr error
		out, runErr = cmd.CombinedOutput()
		return runErr
	})
	if err != nil {
		t.Fatalf("sing-box check завершился с ошибкой: %v\nВывод:\n%s\nКонфиг:\n%s", err, string(out), string(configBytes))
	}
	if strings.Contains(string(out), "deprecated") {
		t.Fatalf("обнаружено предупреждение об устаревших полях sing-box:\n%s", string(out))
	}
}

func TestDefaultTUNConfigPassesSingBoxCheck(t *testing.T) {
	settings := model.DefaultSettings()
	if settings.DirectRu {
		t.Fatal("по умолчанию правило DirectRu должно быть ВЫКЛ")
	}
	if settings.RemoteDNS != "8.8.8.8" || settings.DirectDNS != "1.1.1.1" {
		t.Fatalf("неожиданные дефолтные DNS: remote=%s direct=%s", settings.RemoteDNS, settings.DirectDNS)
	}

	data, err := BuildJSON(BuildInput{
		Settings:        settings,
		Nodes:           sampleNodes(),
		SelectedNodeTag: "NL VLESS Reality",
	})
	if err != nil {
		t.Fatalf("ошибка BuildJSON: %v", err)
	}
	if strings.Contains(string(data), ".xn--p1ai") {
		t.Fatal("при выключенном DirectRu правила .ru/.рф не должны попадать в конфиг")
	}
	validateWithSingBoxBinary(t, data)
}

func TestDirectRuAndSystemProxyAndFakeDNSPassesSingBoxCheck(t *testing.T) {
	settings := model.DefaultSettings()
	settings.Mode = model.ModeSystemProxy
	settings.DirectRu = true
	settings.EnableFakeDNS = true
	settings.TLSTricks = true
	settings.CustomRules = []model.CustomRule{
		{ID: "1", Enabled: true, Match: "domain_suffix", Value: "tracker.example.com", Outbound: "block"},
		{ID: "2", Enabled: true, Match: "ip_cidr", Value: "192.168.77.0/24", Outbound: "direct"},
	}

	data, err := BuildJSON(BuildInput{
		Settings:        settings,
		Nodes:           sampleNodes(),
		SelectedNodeTag: "auto",
	})
	if err != nil {
		t.Fatalf("ошибка BuildJSON: %v", err)
	}
	if !strings.Contains(string(data), ".xn--p1ai") {
		t.Fatal("при включённом DirectRu суффиксы .ru/.рф должны присутствовать")
	}
	if !strings.Contains(string(data), "naydex.net") || !strings.Contains(string(data), "mail.yandex.ru") {
		t.Fatal("при включённом DirectRu должны присутствовать mail.yandex.ru и технические домены экосистемы Яндекса")
	}
	if !strings.Contains(string(data), "openai.ru") || !strings.Contains(string(data), "claude.ru") {
		t.Fatal("при включённом DirectRu и BlockForeignRuMirrors должны блокироваться openai.ru и claude.ru")
	}
	aiIdx := strings.Index(string(data), "openai.ru")
	ruIdx := strings.Index(string(data), "mail.yandex.ru")
	if aiIdx < 0 || ruIdx < 0 || aiIdx > ruIdx {
		t.Fatal("защита openai.ru/claude.ru/google.ru должна стоять строго раньше общего правила DirectRu")
	}
	if !strings.Contains(string(data), "77.88.0.0/18") || !strings.Contains(string(data), `"dns-ru"`) {
		t.Fatal("при включённом DirectRu должны присутствовать подсети Яндекса и российский Geo-DNS (dns-ru)")
	}
	rejectV6Idx := strings.Index(string(data), `"ip_version": 6`)
	sniffIdx := strings.Index(string(data), `"action": "sniff"`)
	if rejectV6Idx < 0 || sniffIdx < 0 || rejectV6Idx > sniffIdx {
		t.Fatalf("отказ IPv6 должен стоять строго ДО sniff, чтобы dual-stack сайты (mail.yandex.ru) не зависали:\n%s", string(data))
	}
	validateWithSingBoxBinary(t, data)
}

func TestGRPCRealityStripsVisionFlowAndPassesSingBoxCheck(t *testing.T) {
	settings := model.DefaultSettings()
	grpcNode := model.Node{
		ID:       "pl1",
		Tag:      "Польша (обход 2 gRpc)",
		Name:     "Польша (обход 2 gRpc)",
		Protocol: model.ProtoVLESS,
		Server:   "pl.example.com",
		Port:     443,
		UUID:     "00000000-0000-4000-8000-000000000d1c",
		Flow:     "xtls-rprx-vision", // Оставленный панелью flow обязан очищаться при gRPC!
		TLS: model.TLSConfig{
			Enabled:         true,
			ServerName:      "www.microsoft.com",
			UTLSFingerprint: "chrome",
			RealityEnabled:  true,
			RealityPubKey:   "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM",
			RealityShortID:  "01020304",
		},
		Transport: model.TransportConfig{
			Type:        "grpc",
			ServiceName: "/gun_service",
		},
	}
	data, err := BuildJSON(BuildInput{
		Settings: settings,
		Nodes:    []model.Node{grpcNode},
	})
	if err != nil {
		t.Fatalf("BuildJSON error: %v", err)
	}
	jsonStr := string(data)
	if strings.Contains(jsonStr, "xtls-rprx-vision") {
		t.Fatalf("flow xtls-rprx-vision должен убираться для gRPC транспорта:\n%s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"service_name": "gun_service"`) {
		t.Fatalf("ведущий слэш в service_name должен очищаться:\n%s", jsonStr)
	}
	validateWithSingBoxBinary(t, data)
}

func TestWhitelistWithDirectRuPrioritizesYandexDirect(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.PerApp.Mode = model.PerAppWhitelist
	settings.PerApp.Targets = []model.AppTargetRule{
		{ID: "1", Enabled: true, Kind: "exe", Name: "Chrome", Value: "chrome.exe"},
	}

	data, err := BuildJSON(BuildInput{
		Settings: settings,
		Nodes:    sampleNodes(),
	})
	if err != nil {
		t.Fatalf("ошибка BuildJSON: %v", err)
	}
	jsonStr := string(data)
	yandexIdx := strings.Index(jsonStr, "77.88.0.0/18")
	chromeIdx := strings.Index(jsonStr, "chrome.exe")
	if yandexIdx < 0 || chromeIdx < 0 || yandexIdx > chromeIdx {
		t.Fatalf("правило DirectRu/Яндекс должно стоять раньше прокси-правила Whitelist:\n%s", jsonStr)
	}
	validateWithSingBoxBinary(t, data)
}

func TestOpenVPNLayerMockStatePassesSingBoxCheck(t *testing.T) {
	settings := model.DefaultSettings()
	settings.OpenVPN.Enabled = true
	settings.OpenVPN.CustomDomains = []string{"git.office.example.org"}

	ovpnMock := &OpenVPNRuntimeState{
		AdapterUp:     true,
		InterfaceName: "OpenVPN Wintun",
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
		t.Fatalf("ошибка BuildJSON с мок-состоянием OpenVPN: %v", err)
	}
	if !strings.Contains(string(data), `"bind_interface": "OpenVPN Wintun"`) {
		t.Fatal("отсутствует bind_interface для адаптера OpenVPN")
	}
	jsonStr := string(data)
	localhostIdx := strings.Index(jsonStr, `"localhost"`)
	singleLabelRegexIdx := strings.Index(jsonStr, `"^[^.]+$"`)
	if localhostIdx < 0 || singleLabelRegexIdx < 0 || localhostIdx > singleLabelRegexIdx {
		t.Fatalf("правило защиты localhost должно стоять РАНЬШЕ корпоративного ^[^.]+$ OpenVPN:\n%s", jsonStr)
	}
	validateWithSingBoxBinary(t, data)
}

func TestOpenVPNPreExcludesGatewayBeforeAdapterUp(t *testing.T) {
	settings := model.DefaultSettings()
	settings.OpenVPN.Enabled = true

	// Адаптер OpenVPN ещё НЕ поднят (пользователь только собирается нажать Connect и пройти 2FA),
	// но IP его шлюза уже известен и обязан попасть в route_exclude_address заранее!
	ovpnWaiting := &OpenVPNRuntimeState{
		AdapterUp:  false,
		GatewayIPs: []string{"198.51.100.77/32"},
	}
	data, err := BuildJSON(BuildInput{
		Settings:     settings,
		Nodes:        sampleNodes(),
		OpenVPNState: ovpnWaiting,
	})
	if err != nil {
		t.Fatalf("BuildJSON error: %v", err)
	}
	if !strings.Contains(string(data), "198.51.100.77/32") {
		t.Fatalf("IP шлюза OpenVPN не попал в route_exclude_address до поднятия адаптера:\n%s", string(data))
	}
	validateWithSingBoxBinary(t, data)
}

func TestPerAppAllSixCombinationsPassSingBoxCheck(t *testing.T) {
	modes := []model.PerAppMode{model.PerAppGlobal, model.PerAppWhitelist, model.PerAppBlacklist}
	ovpnStates := []bool{false, true}

	ovpnMock := &OpenVPNRuntimeState{
		AdapterUp:     true,
		InterfaceName: "OpenVPN Wintun",
		RoutesCIDR:    []string{"10.42.0.0/16"},
		DNSServers:    []string{"10.99.0.1"},
		DNSSuffixes:   []string{".corp.local"},
	}

	for _, mode := range modes {
		for _, ovpnOn := range ovpnStates {
			settings := model.DefaultSettings()
			settings.EnableFakeDNS = true // Должен автоматически гаситься в Whitelist/Blacklist!
			settings.OpenVPN.Enabled = ovpnOn
			settings.PerApp.Mode = mode
			settings.PerApp.Targets = []model.AppTargetRule{
				{ID: "1", Enabled: true, Kind: "folder", Name: "Deadlock", Value: `C:\Games\Deadlock`},
				{ID: "2", Enabled: true, Kind: "exe", Name: "Discord", Value: `C:\Users\Example\AppData\Local\Discord\app-1.0.0\Discord.exe`},
			}

			var st *OpenVPNRuntimeState
			if ovpnOn {
				st = ovpnMock
			}
			data, err := BuildJSON(BuildInput{
				Settings:     settings,
				Nodes:        sampleNodes(),
				OpenVPNState: st,
			})
			if err != nil {
				t.Fatalf("ошибка BuildJSON (mode=%s, ovpn=%v): %v", mode, ovpnOn, err)
			}

			jsonStr := string(data)
			if mode != model.PerAppGlobal && strings.Contains(jsonStr, `"dns-fake"`) {
				t.Fatalf("в режиме %s FakeIP должен быть отключён (защита svchost.exe)", mode)
			}
			if mode == model.PerAppWhitelist && !strings.Contains(jsonStr, `"final": "direct"`) {
				t.Fatalf("в режиме Whitelist route.final должен быть direct:\n%s", jsonStr)
			}
			if mode != model.PerAppGlobal && !strings.Contains(jsonStr, `"process_path_regex"`) {
				t.Fatalf("отсутствует process_path_regex для папки игры в режиме %s", mode)
			}
			validateWithSingBoxBinary(t, data)
		}
	}
}

func TestHybridDPICoordinationWithoutYouTube(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DPI.Enabled = true
	settings.DPI.BypassVPNForDPI = true
	settings.DPI.EnableGames = true
	settings.DPI.EnableDiscord = true
	settings.DPI.EnableYouTube = false

	data, err := BuildJSON(BuildInput{
		Settings: settings,
		Nodes:    sampleNodes(),
	})
	if err != nil {
		t.Fatalf("BuildJSON(Hybrid DPI) ошибка: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, `"discord.com"`) || !strings.Contains(s, `"psynet.gg"`) {
		t.Fatalf("при включённом DPI (Discord+Games) должны присутствовать правила для discord.com и psynet.gg:\n%s", s)
	}
	if strings.Contains(s, `"googlevideo.com"`) {
		t.Fatalf("при EnableYouTube=false YouTube не должен выводиться мимо VPN:\n%s", s)
	}
	validateWithSingBoxBinary(t, data)
}

func TestRuleOverridesGranularCheckboxesPassSingBoxCheck(t *testing.T) {
	settings := model.DefaultSettings()
	settings.DirectRu = true
	settings.DPI.Enabled = true
	settings.DPI.BypassVPNForDPI = true
	settings.DPI.EnableDiscord = true
	settings.RuleOverrides = model.RuleOverrides{
		DisabledBuiltins: map[string][]string{
			"ru_direct_domains": {"vk.com"},
			"dpi_discord":       {"discord.media"},
		},
		AddedItems: map[string][]string{
			"ru_direct_domains": {"gosuslugi.ru"},
			"dpi_web":           {"playvalorant.com"},
		},
	}

	data, err := BuildJSON(BuildInput{
		Settings: settings,
		Nodes:    sampleNodes(),
	})
	if err != nil {
		t.Fatalf("BuildJSON(RuleOverrides) ошибка: %v", err)
	}
	s := string(data)
	if strings.Contains(s, `"vk.com"`) {
		t.Fatalf("отключённый чекбоксом vk.com не должен попадать в прямой список .ru:\n%s", s)
	}
	if !strings.Contains(s, `"gosuslugi.ru"`) || !strings.Contains(s, `"playvalorant.com"`) {
		t.Fatalf("добавленные пользователем домены должны присутствовать в конфиге:\n%s", s)
	}
	validateWithSingBoxBinary(t, data)
}
