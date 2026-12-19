package myvpnaudit

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"net-dpi-emulator/internal/sim"
)

// DPICategories отражает поштучные тумблеры категорий DPI в MyVPN v2 (nil = legacy v1, где включено всё).
type DPICategories struct {
	Games   *bool `json:"enable_games,omitempty"`
	Discord *bool `json:"enable_discord,omitempty"`
	YouTube *bool `json:"enable_youtube,omitempty"`
	Web     *bool `json:"enable_web,omitempty"`
}

// SafeStateSubset читает из app-state.json ТОЛЬКО несекретные настройки маршрутизации и DPI (без подписок и серверов).
type SafeStateSubset struct {
	Settings struct {
		Mode                  string `json:"mode"`
		EnableFakeDNS         bool   `json:"enable_fake_dns"`
		DirectRu              bool   `json:"direct_ru"`
		BlockForeignRuMirrors bool   `json:"block_foreign_ru_mirrors"`
		RuleOverrides         struct {
			DisabledBuiltins map[string][]string `json:"disabled_builtins"`
			AddedItems       map[string][]string `json:"added_items"`
		} `json:"rule_overrides"`
		CustomRules []struct {
			Enabled  bool   `json:"enabled"`
			Match    string `json:"match"`
			Value    string `json:"value"`
			Outbound string `json:"outbound"`
		} `json:"custom_rules"`
		PerApp struct {
			Mode    string `json:"mode"`
			Targets []struct {
				Enabled bool   `json:"enabled"`
				Kind    string `json:"kind"`
				Name    string `json:"name"`
				Value   string `json:"value"`
			} `json:"targets"`
		} `json:"per_app"`
		DPI struct {
			Enabled          bool     `json:"enabled"`
			Preset           string   `json:"preset"`
			GameFilter       string   `json:"game_filter"`
			IPSetMode        string   `json:"ipset_mode"`
			CustomDomains    []string `json:"custom_domains"`
			BypassVPNForDPI  bool     `json:"bypass_vpn_for_dpi"`
			UseRemoteDNS     bool     `json:"use_remote_dns"`
			AutoFixFoolingTS *bool    `json:"auto_fix_fooling_ts"`
			EnableGames      *bool    `json:"enable_games,omitempty"`
			EnableDiscord    *bool    `json:"enable_discord,omitempty"`
			EnableYouTube    *bool    `json:"enable_youtube,omitempty"`
			EnableWeb        *bool    `json:"enable_web,omitempty"`
		} `json:"dpi"`
	} `json:"settings"`
}

// RecordedLaunch — несекретный манифест аргументов winws.exe, сохраняемый MyVPN v2 в runtime/dpi/last-launch.json.
type RecordedLaunch struct {
	PresetID      string   `json:"preset_id"`
	GameFilter    string   `json:"game_filter"`
	IPSetMode     string   `json:"ipset_mode"`
	PhysicalIfIdx int      `json:"physical_if_idx"`
	EnableGames   bool     `json:"enable_games"`
	EnableDiscord bool     `json:"enable_discord"`
	EnableYouTube bool     `json:"enable_youtube"`
	EnableWeb     bool     `json:"enable_web"`
	AdaptedTS     bool     `json:"adapted_ts"`
	Args          []string `json:"args"`
}

// Snapshot объединяет загруженное состояние MyVPN для прогона через эмулятор.
type Snapshot struct {
	SourceDesc     string
	Issues         []string
	PhysicalIfIdx  int
	PresetName     string
	YouTubeInDPI   bool
	DiscordInDPI   bool
	GamesInDPI     bool
	WebInDPI       bool
	IsLegacySchema bool
	State          SafeStateSubset
	SingBox        *sim.SingBoxModel
	Winws          *sim.WinwsModel
}

// StrategyReport описывает свойства одного .bat профиля Zapret при статическом аудите.
type StrategyReport struct {
	ID              string
	FileName        string
	ProfilesCount   int
	UsesFoolingTS   bool
	FoolingModes    string
	DesyncModes     string
	CoversUDPQuic   bool
	CoversDiscordL7 bool
	CoversGamesUDP  bool
}

// LoadLiveRuntime загружает текущие runtime-артефакты из папки ../windows (без чтения серверов/ключей).
func LoadLiveRuntime(myvpnRoot string, host sim.HostEnv) (*Snapshot, error) {
	statePath := filepath.Join(myvpnRoot, "data", "app-state.json")
	cfgPath := filepath.Join(myvpnRoot, "data", "runtime", "active-config.json")
	launchPath := filepath.Join(myvpnRoot, "data", "runtime", "dpi", "last-launch.json")
	listsDir := filepath.Join(myvpnRoot, "data", "runtime", "dpi", "lists")
	zapretRoot := filepath.Join(myvpnRoot, "bin", "zapret")
	sbExe := filepath.Join(myvpnRoot, "bin", "sing-box.exe")

	return LoadFromPaths(statePath, cfgPath, launchPath, listsDir, zapretRoot, sbExe, host)
}

// LoadFromPaths загружает произвольный набор конфигов (живой runtime или тестовый стенд) в Snapshot.
func LoadFromPaths(statePath, cfgPath, launchPath, listsDir, zapretRoot, sbExe string, host sim.HostEnv) (*Snapshot, error) {
	st, err := loadState(statePath)
	if err != nil {
		return nil, err
	}
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("чтение конфига sing-box: %w", err)
	}
	sbModel, err := sim.LoadSingBoxFromJSON(cfgBytes, sbExe)
	if err != nil {
		return nil, err
	}

	dpi := st.Settings.DPI
	snap := &Snapshot{
		State: st, SingBox: sbModel, Winws: &sim.WinwsModel{},
		PhysicalIfIdx:  host.PhysicalIfIdx,
		IsLegacySchema: dpi.EnableGames == nil && dpi.EnableDiscord == nil && dpi.EnableYouTube == nil && dpi.EnableWeb == nil,
	}
	if snap.PhysicalIfIdx == 0 {
		snap.PhysicalIfIdx = sim.SimulateGatewayAwarePhysicalDetector(host)
	}
	if !sbModel.HasTUN || st.Settings.Mode == "system_proxy" {
		snap.Issues = append(snap.Issues, "TUN_REQUIRED: для проверки маршрутов приложений нужен активный TUN")
	}
	if !dpi.Enabled {
		// Манифест предыдущей сессии может остаться на диске после отключения DPI.
		snap.SourceDesc = "DPI выключен в настройках"
		return snap, nil
	}

	snap.PresetName = dpi.Preset
	snap.YouTubeInDPI = boolOrDefault(dpi.EnableYouTube, true)
	snap.DiscordInDPI = boolOrDefault(dpi.EnableDiscord, true)
	snap.GamesInDPI = boolOrDefault(dpi.EnableGames, true) && dpi.GameFilter != "off"
	snap.WebInDPI = boolOrDefault(dpi.EnableWeb, true)
	gf := dpi.GameFilter
	if !snap.GamesInDPI {
		gf = "off"
	}

	// В v2 запуск восстанавливается только из манифеста. Старый .bat не описывает
	// фактическую фильтрацию по категориям, списки и привязку интерфейса.
	var args []string
	var rec *RecordedLaunch
	if launchPath != "" {
		rec, err = loadLaunch(launchPath)
		if err != nil && !(snap.IsLegacySchema && os.IsNotExist(err)) {
			return nil, fmt.Errorf("чтение манифеста запуска DPI: %w", err)
		}
	}
	switch {
	case rec != nil:
		if err := snap.checkLaunch(rec, gf); err != nil {
			return nil, err
		}
		args = rec.Args
		snap.SourceDesc = "v2 launch-manifest"
		if listsDir == "" {
			listsDir = filepath.Join(filepath.Dir(launchPath), "lists")
		}
	case snap.IsLegacySchema:
		batPath := filepath.Join(zapretRoot, "strategies", snap.PresetName+".bat")
		args, err = ParseBatFileArgs(batPath, filepath.Join(zapretRoot, "bin"), listsDir, gf)
		if err != nil {
			return nil, err
		}
		if idx := sim.SimulateNaivePhysicalDetector(host); idx > 0 {
			args = append([]string{fmt.Sprintf("--wf-iface=%d", idx)}, args...)
		}
		snap.SourceDesc = "legacy v1 (реконструкция)"
	default:
		return nil, fmt.Errorf("DPI включён, требуется last-launch.json")
	}
	snap.Winws, err = sim.LoadWinwsFromLists(snap.PresetName, args, listsDir)
	if err != nil {
		return nil, err
	}
	idx := snap.Winws.FilterIfIdx
	if rec != nil && rec.PhysicalIfIdx != idx {
		return nil, fmt.Errorf("LAUNCH_IFACE_MISMATCH: physical_if_idx и --wf-iface не совпадают")
	}
	switch {
	case idx == 0:
		snap.Issues = append(snap.Issues, "DPI_UNBOUND_INTERFACE: в запуске нет привязки к физическому интерфейсу")
	case idx == host.MyVPNTunIfIdx || idx == host.OpenVPNTapIfIdx:
		snap.Issues = append(snap.Issues, "DPI_VIRTUAL_INTERFACE: выбран виртуальный адаптер")
	case host.PhysicalIfIdx == 0 && rec != nil:
		// Только в автоматическом режиме принимаем согласованный индекс из манифеста.
		snap.PhysicalIfIdx = idx
	case idx != snap.PhysicalIfIdx:
		snap.Issues = append(snap.Issues, "DPI_INTERFACE_MISMATCH: --wf-iface не совпадает с физическим интерфейсом стенда")
	}
	return snap, nil
}

// ScanAllStrategies читает флаги .bat без запуска команд и создания фиктивных списков.
func ScanAllStrategies(zapretRoot string) ([]StrategyReport, error) {
	stratDir := filepath.Join(zapretRoot, "strategies")
	listsDir := filepath.Join(zapretRoot, "lists")
	binDir := filepath.Join(zapretRoot, "bin")

	entries, err := os.ReadDir(stratDir)
	if err != nil {
		return nil, err
	}
	var out []StrategyReport
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".bat") || strings.HasPrefix(strings.ToLower(e.Name()), "service") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		args, err := ParseBatFileArgs(filepath.Join(stratDir, e.Name()), binDir, listsDir, "all")
		if err != nil {
			return nil, fmt.Errorf("стратегия %s: %w", id, err)
		}
		wm, err := sim.InspectWinwsArgs(id, args)
		if err != nil {
			return nil, fmt.Errorf("стратегия %s: %w", id, err)
		}
		rep := StrategyReport{
			ID:            id,
			FileName:      e.Name(),
			ProfilesCount: len(wm.Profiles),
		}
		foolSet := map[string]bool{}
		desyncSet := map[string]bool{}
		for _, p := range wm.Profiles {
			if p.DesyncModes != "" {
				desyncSet[p.DesyncModes] = true
			}
			for _, f := range strings.Split(p.Fooling, ",") {
				f = strings.TrimSpace(f)
				if f == "" {
					continue
				}
				foolSet[f] = true
				if strings.EqualFold(f, "ts") {
					rep.UsesFoolingTS = true
				}
			}
			for _, u := range p.FilterUDP {
				if u.From <= 443 && u.To >= 443 && !u.Negate {
					rep.CoversUDPQuic = true
				}
				if u.From <= 7788 && u.To >= 7788 && !u.Negate {
					rep.CoversGamesUDP = true
				}
			}
			for _, l7 := range p.FilterL7 {
				if l7 == "discord" {
					rep.CoversDiscordL7 = true
				}
			}
		}
		rep.FoolingModes = joinSortedKeys(foolSet)
		rep.DesyncModes = joinSortedKeys(desyncSet)
		out = append(out, rep)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("не найдено стратегий .bat")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ParseBatFileArgs разбирает .bat стратегию Zapret в массив аргументов winws.exe.
func ParseBatFileArgs(batPath, binDir, listsDir, gameFilter string) ([]string, error) {
	b, err := os.ReadFile(batPath)
	if err != nil {
		return nil, err
	}
	gfAll, gfTCP, gfUDP := "1024-65535", "1024-65535", "1024-65535"
	switch strings.ToLower(strings.TrimSpace(gameFilter)) {
	case "off", "disabled", "none":
		gfAll, gfTCP, gfUDP = "12", "12", "12"
	case "tcp":
		gfUDP = "12"
	case "udp":
		gfTCP = "12"
	}

	ensureSlash := func(p string) string {
		c := filepath.Clean(p)
		if !strings.HasSuffix(c, string(filepath.Separator)) {
			c += string(filepath.Separator)
		}
		return c
	}

	var joined strings.Builder
	capturing := false
	for _, raw := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "::") || strings.HasPrefix(strings.ToLower(t), "rem ") {
			continue
		}
		if !capturing {
			idx := strings.Index(strings.ToLower(t), `winws.exe"`)
			if idx >= 0 {
				t = strings.TrimSpace(t[idx+len(`winws.exe"`):])
			} else if idx2 := strings.Index(strings.ToLower(t), "winws.exe"); idx2 >= 0 {
				t = strings.TrimSpace(t[idx2+len("winws.exe"):])
			} else {
				continue
			}
			capturing = true
		}
		cont := strings.HasSuffix(t, "^")
		if cont {
			t = strings.TrimSpace(strings.TrimSuffix(t, "^"))
		}
		joined.WriteString(t)
		joined.WriteByte(' ')
		if !cont {
			break
		}
	}
	expanded := strings.NewReplacer(
		"%BIN%", ensureSlash(binDir),
		"%LISTS%", ensureSlash(listsDir),
		"%GameFilterTCP%", gfTCP,
		"%GameFilterUDP%", gfUDP,
		"%GameFilter%", gfAll,
		"^!", "!",
	).Replace(joined.String())

	var args []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(expanded); i++ {
		ch := expanded[i]
		if ch == '"' {
			inQ = !inQ
			continue
		}
		if !inQ && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				args = append(args, strings.TrimSuffix(strings.ReplaceAll(cur.String(), ",,", ","), ","))
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		args = append(args, strings.TrimSuffix(strings.ReplaceAll(cur.String(), ",,", ","), ","))
	}
	if inQ || len(args) == 0 {
		return nil, fmt.Errorf("не удалось разобрать команду запуска winws.exe")
	}
	return args, nil
}

func boolOrDefault(ptr *bool, def bool) bool {
	if ptr == nil {
		return def
	}
	return *ptr
}

func joinSortedKeys(m map[string]bool) string {
	if len(m) == 0 {
		return "none"
	}
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ",")
}
