package service

import (
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

func (r *StartCoreRequest) build(runtimeDir string) ([]byte, error) {
	s := r.Settings
	if s.DryRunMode || (s.Mode != model.ModeTUN && s.Mode != model.ModeTUNAndProxy) {
		return nil, errors.New("служба принимает только запросы TUN")
	}
	if err := s.ValidateTunnelDNS(); err != nil {
		return nil, err
	}
	if s.MixedPort < 1024 || s.ClashAPIPort < 1024 || s.MixedPort == s.ClashAPIPort ||
		len(strings.TrimSpace(s.ClashAPISecret)) < 16 || strings.ContainsAny(s.ClashAPISecret, "\r\n\x00") {
		return nil, errors.New("недопустимые параметры локального API")
	}
	// Legacy settings may still contain the old default name. Never let
	// an IPC client select the name of another program's network adapter.
	s.TunName = model.DefaultSettings().TunName
	if s.MTU != 0 && (s.MTU < 1280 || s.MTU > 65535) {
		return nil, errors.New("недопустимый MTU")
	}
	if s.LatencyTestURL != "" {
		u, err := url.Parse(s.LatencyTestURL)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, errors.New("недопустимый URL проверки задержки")
		}
	}
	for _, node := range r.Nodes {
		if node.Plugin != "" || node.PluginOpts != "" {
			return nil, errors.New("служба не поддерживает плагины узлов")
		}
		if node.Server == "" || node.Port == 0 || strings.ContainsAny(node.Server, "/\\\r\n\x00") {
			return nil, errors.New("недопустимый адрес сервера")
		}
	}
	cfg, err := configgen.BuildStruct(configgen.BuildInput{
		Settings: s, Nodes: r.Nodes, SelectedNodeTag: r.SelectedNodeTag,
		OpenVPNState: r.OpenVPNState, CacheFilePath: filepath.Join(runtimeDir, "cache.db"),
	})
	if err != nil {
		return nil, err
	}
	for _, server := range cfg.DNS.Servers {
		switch server["type"] {
		case "udp", "tcp", "tls", "https", "h3", "quic", "local", "fakeip":
		default:
			return nil, configgen.ErrInvalidDNS
		}
	}
	return json.Marshal(cfg)
}
