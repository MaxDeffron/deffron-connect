package model

import (
	"errors"
	"strings"
)

// Priority lists remain separate even for subscriptions with identical node tags.
type FailoverSettings struct {
	Mode             string              `json:"mode"`
	Priority         map[string][]string `json:"priority"`
	BackgroundChecks bool                `json:"background_checks"`
	AutoReturn       bool                `json:"auto_return"`
	Notify           bool                `json:"notify"`
}

func DefaultFailoverSettings() FailoverSettings {
	return FailoverSettings{Mode: "smart", Priority: make(map[string][]string), Notify: true}
}

type FailoverStatus struct {
	State    string `json:"state"`
	From     string `json:"from"`
	To       string `json:"to"`
	Sequence uint64 `json:"sequence"`
}

func (s AppSettings) ProtectTunnel() bool {
	return s.KillSwitch && !s.DryRunMode && (s.Mode == ModeTUN || s.Mode == ModeTUNAndProxy)
}

func (s AppSettings) ValidateTunnelDNS() error {
	if s.ProtectTunnel() && (strings.EqualFold(strings.TrimSpace(s.DirectDNS), "local") || strings.EqualFold(strings.TrimSpace(s.RemoteDNS), "local")) {
		return errors.New("С Kill Switch укажите DNS-сервер вместо local")
	}
	return nil
}
