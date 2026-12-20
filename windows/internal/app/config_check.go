package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"myvpn/internal/configgen"
	"myvpn/internal/integrity"
)

// Return only fixed result codes and counts. The profile and any checker output
// can contain credentials and must never end up in a shareable report.
type configCheck struct {
	Result string `json:"result"`
	Routes int    `json:"routes"`
	DNS    int    `json:"dns"`
}

func (c *Controller) checkSavedConfig() configCheck {
	settings := c.store.GetSettings()
	var cached *configgen.OpenVPNRuntimeState
	if settings.OpenVPN.Enabled && !settings.DryRunMode {
		cached = c.ovpnWatcher.CurrentState()
	}
	data, err := c.buildConfigBytesFromState(settings, cached)
	if err != nil {
		switch {
		case errors.Is(err, configgen.ErrPortConflict):
			return configCheck{Result: "ports"}
		case errors.Is(err, configgen.ErrInvalidDNS):
			return configCheck{Result: "dns"}
		}
		if p, _ := c.store.ActiveProfile(); p == nil || len(p.Nodes) == 0 {
			return configCheck{Result: "empty"}
		}
		return configCheck{Result: "generation"}
	}
	var cfg struct {
		DNS struct {
			Rules []json.RawMessage `json:"rules"`
		} `json:"dns"`
		Route struct {
			Rules []json.RawMessage `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return configCheck{Result: "generation"}
	}
	result := configCheck{Result: "ok", DNS: len(cfg.DNS.Rules), Routes: len(cfg.Route.Rules)}
	if info, err := os.Stat(c.singBoxExe); err != nil || !info.Mode().IsRegular() {
		result.Result = "missing"
	} else if err := c.localRunner.ValidateConfig(data); err != nil {
		var f *integrity.Failure
		if errors.As(err, &f) {
			result.Result = "integrity"
		} else {
			result.Result = "checker"
		}
	}
	return result
}

func (c *Controller) handleConfigCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, c.checkSavedConfig())
}
