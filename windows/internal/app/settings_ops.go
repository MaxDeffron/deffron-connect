package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

func validPorts(settings model.AppSettings) bool {
	mixed, api := settings.MixedPort, settings.ClashAPIPort
	return mixed >= 1024 && api >= 1024 && mixed != api
}

func (c *Controller) applySettings(ctx context.Context, next model.AppSettings) (int, error) {
	return c.changeSettings(ctx, func(settings *model.AppSettings) error {
		*settings = next
		return nil
	})
}

// Merge partial settings and rule overrides into the latest snapshot under
// the same operation lock as connect, disconnect and session replacement.
func (c *Controller) changeSettings(ctx context.Context, edit func(*model.AppSettings) error) (int, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if err := ctx.Err(); err != nil {
		return http.StatusRequestTimeout, err
	}
	prev := c.store.GetSettings()
	next := cloneSettings(prev)
	if err := edit(&next); err != nil {
		return http.StatusBadRequest, err
	}
	if next.Mode != model.ModeTUN && next.Mode != model.ModeTUNAndProxy && next.Mode != model.ModeSystemProxy {
		return http.StatusBadRequest, fmt.Errorf("укажите режим подключения")
	}
	if next.DirectDNS != prev.DirectDNS {
		if _, err := configgen.DirectDNSServer(next.DirectDNS); err != nil {
			return http.StatusBadRequest, err
		}
	}
	if !validPorts(next) {
		return http.StatusBadRequest, fmt.Errorf("Укажите разные порты от 1024 до 65535")
	}
	c.mu.Lock()
	active := c.state == model.StateConnected || c.usingServiceCore
	stopping := c.shuttingDown
	c.mu.Unlock()
	if stopping {
		return http.StatusConflict, fmt.Errorf("приложение завершает работу")
	}
	// Only the start/stop operations can change runtime DPI ownership.
	next.DPI.Enabled = prev.DPI.Enabled
	if next.DryRunMode && (active || c.ownsDPI()) {
		return http.StatusConflict, fmt.Errorf("перед включением Dry Run отключите VPN и DPI")
	}
	if reflect.DeepEqual(prev, next) {
		return http.StatusOK, nil
	}
	if err := c.store.UpdateSettings(next); err != nil {
		return http.StatusInternalServerError, err
	}
	if next.DryRunMode {
		c.mu.Lock()
		c.resetExitIPLocked()
		c.mu.Unlock()
		c.ovpnWatcher.Stop()
		return http.StatusOK, nil
	}
	if err := c.ApplyStartupPreferences(prev, next); err != nil {
		return http.StatusBadRequest, errors.Join(err, c.store.UpdateSettings(prev))
	}

	// Startup preferences do not affect the running tunnel.
	next = c.store.GetSettings()
	prev.LaunchOnStartup = next.LaunchOnStartup
	prev.ServiceAutostart = next.ServiceAutostart
	if reflect.DeepEqual(prev, next) {
		return http.StatusOK, nil
	}
	reloadDPI := (!reflect.DeepEqual(prev.DPI, next.DPI) || !reflect.DeepEqual(prev.RuleOverrides, next.RuleOverrides) || prev.DirectDNS != next.DirectDNS) && c.ownsDPI()
	if reloadDPI {
		if err := c.launchDPI(ctx, next); err != nil {
			return http.StatusBadRequest, errors.Join(err, c.store.UpdateSettings(prev))
		}
	}
	if !c.isConnected() || !next.OpenVPN.Enabled {
		c.SyncOpenVPNWatcher()
	}
	if c.isConnected() {
		if err := c.connectLocked(ctx); err != nil {
			// A rejected configuration leaves the previous session running.
			if c.isConnected() {
				err = errors.Join(err, c.store.UpdateSettings(prev))
				c.SyncOpenVPNWatcher()
				if reloadDPI {
					err = errors.Join(err, c.launchDPI(ctx, prev))
				}
			}
			return http.StatusBadRequest, err
		}
	}
	return http.StatusOK, nil
}
