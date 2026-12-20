package dpi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"myvpn/internal/model"
	"myvpn/internal/rulescatalog"
)

// LaunchSpec содержит подготовленные параметры запуска winws.exe.
type LaunchSpec struct {
	PresetID             string              `json:"preset_id"`
	GameFilter           string              `json:"game_filter"` // "all" | "udp" | "tcp" | "off"
	IPSetMode            string              `json:"ipset_mode"`  // "loaded" | "any" | "none"
	CustomDomains        []string            `json:"custom_domains,omitempty"`
	ExcludeServerIPs     []string            `json:"exclude_server_ips,omitempty"`
	PhysicalIfIdx        int                 `json:"physical_if_idx,omitempty"`
	CategoriesConfigured bool                `json:"categories_configured,omitempty"`
	EnableGames          bool                `json:"enable_games"`
	EnableDiscord        bool                `json:"enable_discord"`
	EnableYouTube        bool                `json:"enable_youtube"`
	EnableWeb            bool                `json:"enable_web"`
	AutoFixFoolingTS     bool                `json:"auto_fix_fooling_ts"`
	RuleOverrides        model.RuleOverrides `json:"rule_overrides,omitempty"`
	AdaptedTS            bool                `json:"adapted_ts,omitempty"`
}

type recordedLaunchManifest struct {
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

func (s LaunchSpec) normalizedCategories() (games, discord, youtube, web, autoFixTS bool) {
	if !s.CategoriesConfigured {
		return s.GameFilter != "off", true, true, true, true
	}
	return s.EnableGames && s.GameFilter != "off", s.EnableDiscord, s.EnableYouTube, s.EnableWeb, s.AutoFixFoolingTS
}

// ListPresets сканирует папку bin\zapret\strategies и возвращает отсортированный список профилей DPI.
func ListPresets(zapretRoot string) ([]model.DPIPresetInfo, error) {
	stratDir := filepath.Join(zapretRoot, "strategies")
	entries, err := os.ReadDir(stratDir)
	if err != nil {
		return nil, err
	}
	var out []model.DPIPresetInfo
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(e.Name()), ".bat") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		if !ValidPresetID(id) || !shippedPreset(id) {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(stratDir, e.Name()))
		usesTS := batContainsFoolingTS(string(raw))
		out = append(out, model.DPIPresetInfo{
			ID:            id,
			Label:         formatPresetLabel(id),
			FileName:      e.Name(),
			UsesFoolingTS: usesTS,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := presetSortRank(out[i].ID), presetSortRank(out[j].ID)
		if ri != rj {
			return ri < rj
		}
		return naturalLess(out[i].ID, out[j].ID)
	})
	return out, nil
}

func batContainsFoolingTS(content string) bool {
	low := strings.ToLower(content)
	return strings.Contains(low, "fooling=ts") || strings.Contains(low, "fooling=md5sig,ts") || strings.Contains(low, "fooling=ts,")
}

func formatPresetLabel(id string) string {
	if strings.EqualFold(id, "general") {
		return "general (Основной)"
	}
	return id
}

func presetSortRank(id string) int {
	lower := strings.ToLower(id)
	switch {
	case lower == "general":
		return 0
	case strings.Contains(lower, "fake tls auto"):
		return 1
	case strings.Contains(lower, "simple fake"):
		return 2
	case strings.Contains(lower, "(alt"):
		return 3
	default:
		return 4
	}
}

var numChunkRe = regexp.MustCompile(`\d+`)

func naturalLess(a, b string) bool {
	pad := func(s string) string {
		return numChunkRe.ReplaceAllStringFunc(strings.ToLower(s), func(n string) string {
			return fmt.Sprintf("%06s", n)
		})
	}
	return pad(a) < pad(b)
}

// PrepareCommand собирает динамические списки в runtimeDir с учётом выбранных категорий DPI
// и формирует изолированный массив аргументов winws.exe.
func PrepareCommand(zapretRoot, runtimeDir string, spec LaunchSpec) (exePath string, args []string, err error) {
	if err := ValidateLaunchSpec(spec); err != nil {
		return "", nil, err
	}
	enGames, enDiscord, enYouTube, enWeb, autoFixTS := spec.normalizedCategories()
	if !enGames && !enDiscord && !enYouTube && !enWeb && len(spec.CustomDomains) == 0 {
		return "", nil, fmt.Errorf("включите хотя бы одну категорию обхода DPI (например Discord или Игры)")
	}

	binDir := filepath.Join(zapretRoot, "bin")
	exePath = filepath.Join(binDir, "winws.exe")
	if _, statErr := os.Stat(exePath); statErr != nil {
		return "", nil, fmt.Errorf("бинарник winws.exe не найден в %s", binDir)
	}

	presetID := strings.TrimSpace(spec.PresetID)
	if presetID == "" {
		presetID = "general"
	}
	batPath := filepath.Join(zapretRoot, "strategies", presetID+".bat")
	if info, err := os.Lstat(batPath); err != nil || !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("файл стратегии DPI не найден: %s", presetID)
	}

	dpiRuntimeDir := filepath.Join(runtimeDir, "dpi")
	runtimeListsDir := filepath.Join(dpiRuntimeDir, "lists")
	if err := stageRuntimeLists(filepath.Join(zapretRoot, "lists"), runtimeListsDir, spec, enGames, enDiscord, enYouTube, enWeb); err != nil {
		return "", nil, err
	}

	batBytes, err := os.ReadFile(batPath)
	if err != nil {
		return "", nil, err
	}
	effectiveGF := spec.GameFilter
	if !enGames {
		effectiveGF = "off"
	}
	parsedArgs, err := parseStrategyBatArgs(string(batBytes), binDir, runtimeListsDir, effectiveGF)
	if err != nil {
		return "", nil, err
	}

	if err := checkStrategyArgs(parsedArgs, binDir, runtimeListsDir); err != nil {
		return "", nil, err
	}

	filteredArgs, adaptedTS := filterWinwsProfilesAndFooling(parsedArgs, enGames, enDiscord, enWeb, autoFixTS)

	if spec.PhysicalIfIdx > 0 {
		filteredArgs = append([]string{fmt.Sprintf("--wf-iface=%d", spec.PhysicalIfIdx)}, filteredArgs...)
	}

	// Сохраняем несекретный манифест запуска для диагностики и безопасного эмулятора net-dpi-emulator
	manifest := recordedLaunchManifest{
		PresetID:      presetID,
		GameFilter:    effectiveGF,
		IPSetMode:     spec.IPSetMode,
		PhysicalIfIdx: spec.PhysicalIfIdx,
		EnableGames:   enGames,
		EnableDiscord: enDiscord,
		EnableYouTube: enYouTube,
		EnableWeb:     enWeb,
		AdaptedTS:     adaptedTS,
		Args:          filteredArgs,
	}
	if mb, mErr := json.MarshalIndent(manifest, "", "  "); mErr == nil {
		_ = os.WriteFile(filepath.Join(dpiRuntimeDir, "last-launch.json"), mb, 0o600)
	}

	return exePath, filteredArgs, nil
}

func stageRuntimeLists(srcListsDir, dstListsDir string, spec LaunchSpec, enGames, enDiscord, enYouTube, enWeb bool) error {
	if err := os.MkdirAll(dstListsDir, 0o755); err != nil {
		return err
	}

	// 1. Статические исключения
	for _, name := range []string{"list-exclude.txt", "ipset-exclude.txt"} {
		data, err := os.ReadFile(filepath.Join(srcListsDir, name))
		if err != nil || len(strings.TrimSpace(string(data))) == 0 {
			data = []byte("domain.example.abc\n")
		}
		if err := os.WriteFile(filepath.Join(dstListsDir, name), data, 0o600); err != nil {
			return err
		}
	}

	// 2. list-google.txt (отвечает за YouTube + строку stable.dl2.discordapp.net с учётом чекбоксов RuleOverrides)
	effDiscord := rulescatalog.EffectiveList(rulescatalog.GroupDPIDiscord, DiscordDomains, spec.RuleOverrides)
	effYouTube := rulescatalog.EffectiveList(rulescatalog.GroupDPIYouTube, YouTubeDomains, spec.RuleOverrides)
	effGames := rulescatalog.EffectiveList(rulescatalog.GroupDPIGames, GamingDomains, spec.RuleOverrides)
	effWeb := rulescatalog.EffectiveList(rulescatalog.GroupDPIWeb, rulescatalog.BuiltinDPIWebGeneralDomains, spec.RuleOverrides)

	var googleKept []string
	if enDiscord {
		for _, d := range effDiscord {
			if strings.EqualFold(d, "stable.dl2.discordapp.net") {
				googleKept = append(googleKept, d)
			}
		}
	}
	if enYouTube {
		googleKept = append(googleKept, effYouTube...)
	}
	if len(googleKept) == 0 {
		googleKept = []string{"domain.example.abc"}
	}
	if err := os.WriteFile(filepath.Join(dstListsDir, "list-google.txt"), []byte(strings.Join(googleKept, "\n")+"\n"), 0o600); err != nil {
		return err
	}

	// 3. list-general.txt (эффективные домены Discord + общие веб/Cloudflare домены с учётом чекбоксов RuleOverrides)
	var genKept []string
	if enWeb {
		for _, s := range effWeb {
			if !strings.ContainsAny(s, " \t/\\") {
				genKept = append(genKept, s)
			}
		}
	}
	if enDiscord {
		for _, s := range effDiscord {
			if !strings.EqualFold(s, "stable.dl2.discordapp.net") && !strings.ContainsAny(s, " \t/\\") {
				genKept = append(genKept, s)
			}
		}
	}
	if len(genKept) == 0 {
		genKept = []string{"domain.example.abc"}
	}
	if err := os.WriteFile(filepath.Join(dstListsDir, "list-general.txt"), []byte(strings.Join(genKept, "\n")+"\n"), 0o600); err != nil {
		return err
	}

	// 4. ipset-all.txt
	ipsetPath := filepath.Join(dstListsDir, "ipset-all.txt")
	mode := strings.ToLower(strings.TrimSpace(spec.IPSetMode))
	if !enGames && !enWeb {
		mode = "none"
	}
	switch mode {
	case "any":
		if err := os.WriteFile(ipsetPath, []byte(""), 0o600); err != nil {
			return err
		}
	case "none":
		if err := os.WriteFile(ipsetPath, []byte("203.0.113.113/32\n"), 0o600); err != nil {
			return err
		}
	default:
		baseData, err := os.ReadFile(filepath.Join(srcListsDir, "ipset-all.base.txt"))
		if err != nil || len(strings.TrimSpace(string(baseData))) == 0 {
			baseData = []byte("203.0.113.113/32\n")
		}
		if err := os.WriteFile(ipsetPath, baseData, 0o600); err != nil {
			return err
		}
	}

	// 5. list-general-user.txt (игровые домены при включённой категории Игр + пользовательские домены)
	seenDom := map[string]bool{}
	var domLines []string
	var sourceDoms []string
	if enGames {
		sourceDoms = append(sourceDoms, effGames...)
	}
	sourceDoms = append(sourceDoms, spec.CustomDomains...)
	sourceDoms = append(sourceDoms, spec.RuleOverrides.AddedItems[rulescatalog.GroupDPIWeb]...)
	for _, d := range sourceDoms {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean == "" || strings.ContainsAny(clean, " \t/\\") || seenDom[clean] {
			continue
		}
		seenDom[clean] = true
		domLines = append(domLines, clean)
	}
	if len(domLines) == 0 {
		domLines = []string{"domain.example.abc"}
	}
	if err := os.WriteFile(filepath.Join(dstListsDir, "list-general-user.txt"), []byte(strings.Join(domLines, "\n")+"\n"), 0o600); err != nil {
		return err
	}

	// 6. list-exclude-user.txt: явно исключаем отключённые категории И отдельные выключенные чекбоксом встроенные домены!
	var exclDoms []string
	if !enYouTube {
		exclDoms = append(exclDoms, YouTubeDomains...)
	} else {
		exclDoms = append(exclDoms, rulescatalog.DisabledBuiltinsList(rulescatalog.GroupDPIYouTube, YouTubeDomains, spec.RuleOverrides)...)
	}
	if !enDiscord {
		exclDoms = append(exclDoms, DiscordDomains...)
	} else {
		exclDoms = append(exclDoms, rulescatalog.DisabledBuiltinsList(rulescatalog.GroupDPIDiscord, DiscordDomains, spec.RuleOverrides)...)
	}
	if enGames {
		exclDoms = append(exclDoms, rulescatalog.DisabledBuiltinsList(rulescatalog.GroupDPIGames, GamingDomains, spec.RuleOverrides)...)
	}
	if enWeb {
		exclDoms = append(exclDoms, rulescatalog.DisabledBuiltinsList(rulescatalog.GroupDPIWeb, rulescatalog.BuiltinDPIWebGeneralDomains, spec.RuleOverrides)...)
	}
	if len(exclDoms) == 0 {
		exclDoms = []string{"domain.example.abc"}
	}
	if err := os.WriteFile(filepath.Join(dstListsDir, "list-exclude-user.txt"), []byte(strings.Join(exclDoms, "\n")+"\n"), 0o600); err != nil {
		return err
	}

	// 7. ipset-exclude-user.txt
	excl := []string{"127.0.0.0/8", "172.20.0.0/30", "198.18.0.0/15"}
	excl = append(excl, serverPrefixes(spec.ExcludeServerIPs)...)
	return os.WriteFile(filepath.Join(dstListsDir, "ipset-exclude-user.txt"), []byte(strings.Join(excl, "\n")+"\n"), 0o600)
}

func serverPrefixes(values []string) []string {
	var prefixes []string
	seen := make(map[netip.Prefix]bool)
	for _, v := range values {
		v = strings.TrimSpace(v)
		p, err := netip.ParsePrefix(v)
		if err != nil {
			addr, err := netip.ParseAddr(v)
			if err != nil || addr.Zone() != "" {
				continue
			}
			addr = addr.Unmap()
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p.String())
		}
	}
	return prefixes
}

func parseStrategyBatArgs(batContent, binDir, listsDir, gameFilterMode string) ([]string, error) {
	gfAll, gfTCP, gfUDP := "1024-65535", "1024-65535", "1024-65535"
	switch strings.ToLower(strings.TrimSpace(gameFilterMode)) {
	case "off", "disabled", "none":
		gfAll, gfTCP, gfUDP = "12", "12", "12"
	case "tcp":
		gfUDP = "12"
	case "udp":
		gfTCP = "12"
	}

	rawLines := strings.Split(strings.ReplaceAll(batContent, "\r\n", "\n"), "\n")
	var joined strings.Builder
	capturing := false
	for _, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "::") || strings.HasPrefix(strings.ToLower(trimmed), "rem ") {
			continue
		}
		if !capturing {
			idx := strings.Index(strings.ToLower(trimmed), `winws.exe"`)
			if idx < 0 {
				idx = strings.Index(strings.ToLower(trimmed), "winws.exe")
				if idx < 0 {
					continue
				}
				trimmed = strings.TrimSpace(trimmed[idx+len("winws.exe"):])
			} else {
				trimmed = strings.TrimSpace(trimmed[idx+len(`winws.exe"`):])
			}
			capturing = true
		}
		hasCont := strings.HasSuffix(trimmed, "^")
		if hasCont {
			trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, "^"))
		}
		joined.WriteString(trimmed)
		joined.WriteByte(' ')
		if !hasCont {
			break
		}
	}

	cmdLine := joined.String()
	if strings.TrimSpace(cmdLine) == "" {
		return nil, fmt.Errorf("в файле стратегии не найдена команда запуска winws.exe")
	}
	expanded := strings.NewReplacer(
		"%BIN%", ensureTrailingSeparator(binDir),
		"%LISTS%", ensureTrailingSeparator(listsDir),
		"%GameFilterTCP%", gfTCP,
		"%GameFilterUDP%", gfUDP,
		"%GameFilter%", gfAll,
		"^!", "!",
	).Replace(cmdLine)

	tokens := splitBatchArgs(expanded)
	if len(tokens) == 0 {
		return nil, fmt.Errorf("пустой список аргументов стратегии winws.exe")
	}
	return tokens, nil
}

func splitBatchArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	for i := range args {
		args[i] = strings.TrimSuffix(strings.ReplaceAll(args[i], ",,", ","), ",")
	}
	return args
}

func ensureTrailingSeparator(p string) string {
	clean := filepath.Clean(p)
	if !os.IsPathSeparator(clean[len(clean)-1]) {
		clean += string(filepath.Separator)
	}
	return clean
}
