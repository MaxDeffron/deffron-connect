package myvpnaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

func loadState(path string) (SafeStateSubset, error) {
	var st SafeStateSubset
	b, err := os.ReadFile(path)
	if err != nil {
		return st, fmt.Errorf("чтение app-state.json: %w", err)
	}
	// Различаем явное false и пропущенное поле. В последнем случае нельзя
	// полагаться ни на старый манифест, ни на нулевые значения настроек.
	var required struct {
		Settings struct {
			DPI struct {
				Enabled *bool `json:"enabled"`
			} `json:"dpi"`
		} `json:"settings"`
	}
	if json.Unmarshal(b, &required) != nil || required.Settings.DPI.Enabled == nil || json.Unmarshal(b, &st) != nil {
		return st, errors.New("некорректный app-state.json, требуется settings.dpi.enabled")
	}
	switch st.Settings.Mode {
	case "", "tun", "tun_and_proxy", "system_proxy":
	default:
		return st, errors.New("неизвестный режим MyVPN")
	}
	switch st.Settings.PerApp.Mode {
	case "", "global", "blacklist", "whitelist":
	default:
		return st, errors.New("неизвестный режим per_app")
	}
	dpi := &st.Settings.DPI
	if !dpi.Enabled {
		return st, nil
	}
	dpi.Preset = strings.TrimSpace(dpi.Preset)
	if dpi.Preset == "" {
		dpi.Preset = "general"
	}
	if strings.ContainsAny(dpi.Preset, "/\\:\r\n") || dpi.Preset == "." || dpi.Preset == ".." {
		return st, errors.New("некорректное имя стратегии DPI")
	}
	switch dpi.GameFilter {
	case "":
		dpi.GameFilter = "all"
	case "all", "udp", "tcp", "off":
	default:
		return st, errors.New("неизвестный game_filter")
	}
	switch dpi.IPSetMode {
	case "":
		dpi.IPSetMode = "loaded"
	case "loaded", "any", "none":
	default:
		return st, errors.New("неизвестный ipset_mode")
	}
	return st, nil
}

func loadLaunch(path string) (*RecordedLaunch, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec RecordedLaunch
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &rec) != nil || json.Unmarshal(b, &fields) != nil || len(rec.Args) == 0 {
		return nil, errors.New("некорректный last-launch.json или пустые args")
	}
	for _, f := range []string{"preset_id", "game_filter", "ipset_mode", "physical_if_idx", "enable_games", "enable_discord", "enable_youtube", "enable_web"} {
		if v, ok := fields[f]; !ok || string(v) == "null" {
			return nil, fmt.Errorf("в last-launch.json отсутствует поле %s", f)
		}
	}
	return &rec, nil
}

func (s *Snapshot) checkLaunch(r *RecordedLaunch, effectiveGameFilter string) error {
	dpi := s.State.Settings.DPI
	switch {
	case !strings.EqualFold(s.PresetName, r.PresetID):
		return errors.New("STALE_LAUNCH: стратегия не совпадает с app-state.json")
	case r.GameFilter != effectiveGameFilter || r.IPSetMode != dpi.IPSetMode:
		return errors.New("STALE_LAUNCH: game_filter или ipset_mode не совпадает с app-state.json")
	case r.EnableGames != s.GamesInDPI || r.EnableDiscord != s.DiscordInDPI || r.EnableYouTube != s.YouTubeInDPI || r.EnableWeb != s.WebInDPI:
		return errors.New("STALE_LAUNCH: категории DPI не совпадают с app-state.json")
	case r.AdaptedTS && dpi.AutoFixFoolingTS != nil && !*dpi.AutoFixFoolingTS:
		return errors.New("STALE_LAUNCH: adapted_ts не соответствует app-state.json")
	}
	return nil
}
