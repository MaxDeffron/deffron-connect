package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"myvpn/internal/model"
	"myvpn/internal/parser"
)

type persistedState struct {
	Settings        model.AppSettings `json:"settings"`
	Profiles        []model.Profile   `json:"profiles"`
	ActiveProfileID string            `json:"active_profile_id"`
	SelectedNodeTag string            `json:"selected_node_tag"`
}

// Store отвечает за потокобезопасное хранение профилей и настроек в JSON.
type Store struct {
	mu   sync.RWMutex
	path string
	data persistedState
}

func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		path: filepath.Join(dataDir, "app-state.json"),
	}
	if err := s.loadOrInit(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) loadOrInit() error {
	b, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var loaded persistedState
		// Seed only new fields. An explicit false survives an upgrade and a
		// missing mode still fails schema validation.
		loaded.Settings.KillSwitch = true
		loaded.Settings.Failover = model.DefaultFailoverSettings()
		// Preserve the original bytes on a partial write or an incompatible schema.
		if err := json.Unmarshal(b, &loaded); err != nil {
			return err
		}
		switch loaded.Settings.Mode {
		case model.ModeTUN, model.ModeTUNAndProxy, model.ModeSystemProxy:
		default:
			return errors.New("app-state.json: missing or unknown settings.mode")
		}

		rawStr := string(b)
		if !strings.Contains(rawStr, `"block_foreign_ru_mirrors"`) {
			loaded.Settings.BlockForeignRuMirrors = true
		}
		if !strings.Contains(rawStr, `"enable_discord"`) {
			defDPI := model.DefaultDPISettings()
			loaded.Settings.DPI.BypassVPNForDPI = defDPI.BypassVPNForDPI
			loaded.Settings.DPI.AutoFixFoolingTS = defDPI.AutoFixFoolingTS
			loaded.Settings.DPI.EnableGames = loaded.Settings.DPI.GameFilter != "off"
			loaded.Settings.DPI.EnableDiscord = defDPI.EnableDiscord
			loaded.Settings.DPI.EnableYouTube = defDPI.EnableYouTube
			loaded.Settings.DPI.EnableWeb = defDPI.EnableWeb
		}
		s.data = loaded
	}
	if s.data.Settings.Mode == "" {
		s.data.Settings = model.DefaultSettings()
	}
	if s.data.Settings.Failover.Mode == "" {
		s.data.Settings.Failover.Mode = model.DefaultFailoverSettings().Mode
	}
	if s.data.Settings.TunName == "myvpn-tun" || s.data.Settings.TunName == "" {
		s.data.Settings.TunName = model.DefaultSettings().TunName
	}
	if s.data.Settings.DPI.Preset == "" {
		s.data.Settings.DPI.Preset = "general"
	}
	if s.data.Settings.DPI.GameFilter == "" {
		s.data.Settings.DPI.GameFilter = "all"
	}
	if s.data.Settings.DPI.IPSetMode == "" {
		s.data.Settings.DPI.IPSetMode = "loaded"
	}
	if s.data.Settings.DPI.CustomDomains == nil {
		s.data.Settings.DPI.CustomDomains = []string{}
	}
	if s.data.Settings.PerApp.Mode == "" {
		s.data.Settings.PerApp.Mode = model.PerAppGlobal
	}
	if len(s.data.Settings.PerApp.Presets) == 0 {
		s.data.Settings.PerApp.Presets = model.DefaultPerAppPresets()
	}
	if s.data.Settings.PerApp.Targets == nil {
		s.data.Settings.PerApp.Targets = []model.AppTargetRule{}
	}
	// Older state files may omit these ports. Keep the saved and runtime values in sync.
	if s.data.Settings.MixedPort == 0 {
		s.data.Settings.MixedPort = model.DefaultSettings().MixedPort
	}
	if s.data.Settings.ClashAPIPort == 0 {
		s.data.Settings.ClashAPIPort = model.DefaultSettings().ClashAPIPort
	}
	if s.data.Settings.ClashAPISecret == "" {
		s.data.Settings.ClashAPISecret = randomHex(16)
	}
	if s.data.Settings.DeviceHWID == "" {
		s.data.Settings.DeviceHWID = parser.DefaultDeviceHWID()
	}
	if s.data.SelectedNodeTag == "" {
		s.data.SelectedNodeTag = "auto"
	}
	if s.data.Profiles == nil {
		s.data.Profiles = []model.Profile{}
	}
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	f, err := os.CreateTemp(dir, "app-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func cloneSettings(in model.AppSettings) model.AppSettings {
	out := in
	out.Failover.Priority = make(map[string][]string, len(in.Failover.Priority))
	for profile, order := range in.Failover.Priority {
		out.Failover.Priority[profile] = append([]string{}, order...)
	}
	if in.OpenVPN.CustomDomains != nil {
		out.OpenVPN.CustomDomains = append([]string(nil), in.OpenVPN.CustomDomains...)
	}
	if in.OpenVPN.CustomCIDRs != nil {
		out.OpenVPN.CustomCIDRs = append([]string(nil), in.OpenVPN.CustomCIDRs...)
	}
	if in.DPI.CustomDomains != nil {
		out.DPI.CustomDomains = append([]string(nil), in.DPI.CustomDomains...)
	}
	// Keep empty application lists as JSON arrays, including legacy null values.
	out.PerApp.Targets = append([]model.AppTargetRule{}, in.PerApp.Targets...)
	out.PerApp.Presets = make([]model.PerAppPreset, len(in.PerApp.Presets))
	for i, p := range in.PerApp.Presets {
		p.Targets = append([]model.AppTargetRule{}, p.Targets...)
		out.PerApp.Presets[i] = p
	}
	if in.CustomRules != nil {
		out.CustomRules = append([]model.CustomRule(nil), in.CustomRules...)
	}
	if in.RuleOverrides.DisabledBuiltins != nil {
		out.RuleOverrides.DisabledBuiltins = make(map[string][]string, len(in.RuleOverrides.DisabledBuiltins))
		for k, v := range in.RuleOverrides.DisabledBuiltins {
			out.RuleOverrides.DisabledBuiltins[k] = append([]string(nil), v...)
		}
	}
	if in.RuleOverrides.AddedItems != nil {
		out.RuleOverrides.AddedItems = make(map[string][]string, len(in.RuleOverrides.AddedItems))
		for k, v := range in.RuleOverrides.AddedItems {
			out.RuleOverrides.AddedItems[k] = append([]string(nil), v...)
		}
	}
	return out
}

func cloneProfile(in model.Profile) model.Profile {
	out := in
	if in.Nodes != nil {
		out.Nodes = make([]model.Node, len(in.Nodes))
		for i, n := range in.Nodes {
			cn := n
			if n.TLS.ALPN != nil {
				cn.TLS.ALPN = append([]string(nil), n.TLS.ALPN...)
			}
			if n.WG.LocalAddresses != nil {
				cn.WG.LocalAddresses = append([]string(nil), n.WG.LocalAddresses...)
			}
			if n.WG.Reserved != nil {
				cn.WG.Reserved = append([]uint8(nil), n.WG.Reserved...)
			}
			out.Nodes[i] = cn
		}
	}
	return out
}

func (s *Store) GetSettings() model.AppSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneSettings(s.data.Settings)
}

func (s *Store) UpdateSettings(next model.AppSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next = cloneSettings(next)
	if next.ClashAPISecret == "" || next.ClashAPISecret == "<redacted>" {
		next.ClashAPISecret = s.data.Settings.ClashAPISecret
	}
	if next.DeviceHWID == "" || next.DeviceHWID == "<redacted>" {
		next.DeviceHWID = s.data.Settings.DeviceHWID
	}
	// Автосинхронизация активного пресета при добавлении/удалении/переключении игр и программ
	if next.PerApp.ActivePresetID != "" && (next.PerApp.Mode == model.PerAppWhitelist || next.PerApp.Mode == model.PerAppBlacklist) {
		for i := range next.PerApp.Presets {
			if next.PerApp.Presets[i].ID == next.PerApp.ActivePresetID {
				// A mode switch starts a separate list, even for an older client
				// that accidentally carried over the previous preset ID.
				if next.PerApp.Presets[i].Mode != next.PerApp.Mode {
					next.PerApp.ActivePresetID = ""
					break
				}
				cpTargets := make([]model.AppTargetRule, len(next.PerApp.Targets))
				copy(cpTargets, next.PerApp.Targets)
				next.PerApp.Presets[i].Targets = cpTargets
				break
			}
		}
	}
	prev := s.data.Settings
	s.data.Settings = next
	if err := s.saveLocked(); err != nil {
		s.data.Settings = prev
		return err
	}
	return nil
}

// Selection возвращает только идентификаторы для опроса статуса.
func (s *Store) Selection() (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.ActiveProfileID, s.data.SelectedNodeTag
}

func (s *Store) GetProfiles() ([]model.Profile, string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Profile, len(s.data.Profiles))
	for i := range s.data.Profiles {
		out[i] = cloneProfile(s.data.Profiles[i])
	}
	return out, s.data.ActiveProfileID, s.data.SelectedNodeTag
}

func (s *Store) ActiveProfile() (*model.Profile, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].ID == s.data.ActiveProfileID {
			cp := cloneProfile(s.data.Profiles[i])
			return &cp, s.data.SelectedNodeTag
		}
	}
	if len(s.data.Profiles) > 0 {
		cp := cloneProfile(s.data.Profiles[0])
		return &cp, s.data.SelectedNodeTag
	}
	return nil, s.data.SelectedNodeTag
}

func (s *Store) UpsertProfile(p model.Profile, makeActive bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.data
	s.data.Profiles = slices.Clone(prev.Profiles)
	p = cloneProfile(p)
	found := false
	for i := range s.data.Profiles {
		if s.data.Profiles[i].ID == p.ID {
			s.data.Profiles[i] = p
			found = true
			break
		}
	}
	if !found {
		s.data.Profiles = append(s.data.Profiles, p)
	}
	if makeActive || s.data.ActiveProfileID == "" {
		if s.data.ActiveProfileID != p.ID {
			s.data.SelectedNodeTag = "auto"
		}
		s.data.ActiveProfileID = p.ID
	}
	if err := s.saveLocked(); err != nil {
		s.data = prev
		return err
	}
	return nil
}

func (s *Store) DeleteProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.data
	filtered := make([]model.Profile, 0, len(s.data.Profiles))
	for _, p := range s.data.Profiles {
		if p.ID != id {
			filtered = append(filtered, p)
		}
	}
	s.data.Profiles = filtered
	s.data.Settings = cloneSettings(s.data.Settings)
	delete(s.data.Settings.Failover.Priority, id)
	if s.data.ActiveProfileID == id {
		s.data.SelectedNodeTag = "auto"
		if len(filtered) > 0 {
			s.data.ActiveProfileID = filtered[0].ID
		} else {
			s.data.ActiveProfileID = ""
		}
	}
	if err := s.saveLocked(); err != nil {
		s.data = prev
		return err
	}
	return nil
}

func (s *Store) SetSelection(profileID, nodeTag string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prevID, prevTag := s.data.ActiveProfileID, s.data.SelectedNodeTag
	if profileID != "" {
		s.data.ActiveProfileID = profileID
	}
	if nodeTag != "" {
		s.data.SelectedNodeTag = nodeTag
	}
	if err := s.saveLocked(); err != nil {
		s.data.ActiveProfileID, s.data.SelectedNodeTag = prevID, prevTag
		return err
	}
	return nil
}

func randomHex(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
