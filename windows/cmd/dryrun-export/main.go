package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"myvpn/internal/configgen"
	"myvpn/internal/dpi"
	"myvpn/internal/model"
)

// dryrun-export генерирует реальный конфиг sing-box + списки и манифест запуска winws.exe (без секретов и без запуска драйверов)
// для автоматической сквозной проверки новой версии MyVPN через ../emulator.
func main() {
	outDir := flag.String("out", "", "Папка для выгрузки dry-run артефактов")
	preset := flag.String("preset", "general (ALT13)", "Стратегия DPI для проверки")
	yt := flag.Bool("youtube-dpi", false, "Включить ли YouTube в DPI")
	matrix := flag.Bool("matrix", false, "Export all offline regression scenarios")
	flag.Parse()

	if *outDir == "" {
		fmt.Fprintln(os.Stderr, "укажите --out <dir>")
		os.Exit(2)
	}
	abs, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cases := []scenario{{"", "", true, true, *yt}}
	if *matrix {
		cases = []scenario{
			{"hybrid", "", true, true, false},
			{"youtube", "", true, true, true},
			{"direct-ru", "", false, true, false},
			{"global", "", false, false, false},
			{"whitelist", "", true, true, true},
			{"custom", "", true, true, false},
			{"openvpn", "", false, true, false},
		}
	}
	for _, test := range cases {
		test.preset = *preset
		if err := test.export(filepath.Join(abs, test.name)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

type scenario struct {
	name, preset             string
	dpiOn, directRu, youtube bool
}

func (test scenario) export(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	settings := model.DefaultSettings()
	settings.DirectRu = test.directRu
	settings.BlockForeignRuMirrors = test.directRu
	settings.DPI.Enabled = test.dpiOn
	settings.DPI.Preset = test.preset
	settings.DPI.GameFilter = "all"
	settings.DPI.IPSetMode = "loaded"
	settings.DPI.BypassVPNForDPI = true
	settings.DPI.AutoFixFoolingTS = true
	settings.DPI.EnableGames = true
	settings.DPI.EnableDiscord = true
	settings.DPI.EnableYouTube = test.youtube
	settings.DPI.EnableWeb = true

	// Synthetic fixture for two directory rules and one executable rule.
	settings.PerApp.Mode = model.PerAppBlacklist
	settings.PerApp.Targets = []model.AppTargetRule{
		{ID: "rl", Enabled: true, Kind: "folder", Name: "Rocket League", Value: `C:\Program Files (x86)\Steam\steamapps\common\rocketleague`},
		{ID: "dl", Enabled: true, Kind: "folder", Name: "Deadlock", Value: `C:\Games\Deadlock`},
		{ID: "ff", Enabled: true, Kind: "exe", Name: "Firefox", Value: `C:\Program Files\Mozilla Firefox\firefox.exe`},
	}

	if !test.dpiOn {
		settings.PerApp.Mode = model.PerAppGlobal
		settings.PerApp.Targets = []model.AppTargetRule{}
	}

	var ovpn *configgen.OpenVPNRuntimeState
	switch test.name {
	case "whitelist":
		settings.PerApp.Mode = model.PerAppWhitelist
		settings.PerApp.Targets = []model.AppTargetRule{
			{ID: "browser", Enabled: true, Kind: "exe", Value: "chrome.exe"},
			{ID: "chat", Enabled: true, Kind: "exe", Value: "Discord.exe"},
		}
		settings.DPI.UseRemoteDNS = true
	case "custom":
		settings.CustomRules = []model.CustomRule{
			{Enabled: true, Match: "domain", Value: "gateway.discord.gg", Outbound: "proxy"},
			{Enabled: true, Match: "domain", Value: "discord.com", Outbound: "direct"},
			{Enabled: true, Match: "domain", Value: "discord.com", Outbound: "block"},
		}
	case "openvpn":
		settings.OpenVPN.Enabled = true
		settings.DomainStrategy = model.StrategyAsIs
		ovpn = &configgen.OpenVPNRuntimeState{
			AdapterUp: true, Driver: "tap", InterfaceName: "Demo OpenVPN", GatewayIPs: []string{"192.0.2.40/32"},
			DNSServers: []string{"192.0.2.53", "192.0.2.54"}, DNSSuffixes: []string{"corp.test"},
			RoutesCIDR:      []string{"10.42.0.0/16"},
			DomainResolvers: map[string][]string{".int.example.ru": {"10.42.0.53", "10.42.0.54"}},
			ReservedDomains: []string{".offline.example.ru"},
		}
	}
	nodes := []model.Node{
		{
			ID: "n1", Tag: "nl-vless", Name: "Netherlands Reality", Protocol: model.ProtoVLESS,
			Server: "198.51.100.10", Port: 443, UUID: "00000000-0000-4000-8000-00000000071c",
			TLS: model.TLSConfig{Enabled: true, ServerName: "www.microsoft.com", UTLSFingerprint: "chrome", RealityEnabled: true, RealityPubKey: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM", RealityShortID: "01020304"},
		},
	}

	cfgBytes, err := configgen.BuildJSON(configgen.BuildInput{
		Settings:        settings,
		Nodes:           nodes,
		SelectedNodeTag: "nl-vless",
		CacheFilePath:   filepath.Join(dir, "cache.db"),
		OpenVPNState:    ovpn,
	})
	if err != nil {
		return fmt.Errorf("BuildJSON: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "active-config.json"), cfgBytes, 0o600); err != nil {
		return err
	}
	sb, err := json.MarshalIndent(map[string]any{"settings": settings}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "app-state.json"), sb, 0o600); err != nil {
		return err
	}
	if !test.dpiOn {
		return nil
	}

	// Match the emulator's synthetic Ethernet NIC, regardless of live VPNs or adapters.
	const ifIdx = 11
	_, _, err = dpi.PrepareCommand(filepath.Join("bin", "zapret"), dir, dpi.LaunchSpec{
		PresetID:             settings.DPI.Preset,
		GameFilter:           settings.DPI.GameFilter,
		IPSetMode:            settings.DPI.IPSetMode,
		PhysicalIfIdx:        ifIdx,
		CategoriesConfigured: true,
		EnableGames:          settings.DPI.EnableGames,
		EnableDiscord:        settings.DPI.EnableDiscord,
		EnableYouTube:        settings.DPI.EnableYouTube,
		EnableWeb:            settings.DPI.EnableWeb,
		AutoFixFoolingTS:     settings.DPI.AutoFixFoolingTS,
	})
	if err != nil {
		return fmt.Errorf("PrepareCommand: %w", err)
	}
	_, err = os.Stat(filepath.Join(dir, "dpi", "last-launch.json"))
	return err
}
