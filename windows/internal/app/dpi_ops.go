package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"myvpn/internal/dpi"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
	"myvpn/internal/service"
)

func (c *Controller) zapretDir() string {
	return filepath.Join(c.rootDir, "bin", "zapret")
}

// ListDPIPresets возвращает список всех стратегий обхода DPI из bin\zapret\strategies.
func (c *Controller) ListDPIPresets() []model.DPIPresetInfo {
	list, err := dpi.ListPresets(c.zapretDir())
	if err != nil {
		return []model.DPIPresetInfo{}
	}
	return list
}

// StartDPI and StopDPI each own opMu for the entire change. Reapplying a
// running strategy during a settings edit must not start a second reconnect.
func (c *Controller) StartDPI(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	stopping := c.shuttingDown
	c.mu.Unlock()
	if stopping {
		return fmt.Errorf("приложение завершает работу")
	}
	settings := c.store.GetSettings()
	if err := c.launchDPI(ctx, settings); err != nil {
		return err
	}
	if settings.DryRunMode {
		return nil
	}
	if err := c.setDPIEnabledLocked(true); err != nil {
		return errors.Join(err, c.stopDPILocked(ctx))
	}
	if c.isConnected() {
		return c.connectLocked(ctx)
	}
	return nil
}

func (c *Controller) StopDPI(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	enabled := c.store.GetSettings().DPI.Enabled
	if err := c.stopDPILocked(ctx); err != nil {
		return err
	}
	if enabled && c.isConnected() {
		return c.connectLocked(ctx)
	}
	return nil
}

func (c *Controller) setDPIEnabledLocked(enabled bool) error {
	settings := c.store.GetSettings()
	if settings.DPI.Enabled == enabled {
		return nil
	}
	settings.DPI.Enabled = enabled
	return c.store.UpdateSettings(settings)
}

func (c *Controller) ownsDPI() bool {
	c.mu.Lock()
	viaService := c.usingServiceDPI
	c.mu.Unlock()
	return viaService || c.localDPI.Status().Running
}

func (c *Controller) launchDPILocked(ctx context.Context, settings model.AppSettings) error {
	// Catch an incomplete portable kit before DNS lookups or a UAC prompt.
	release, err := dpi.HoldKit(c.zapretDir(), settings.DPI.Preset)
	if err != nil {
		return err
	}
	release()
	spec, err := c.buildDPILaunchSpec(ctx, settings)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// В режиме Dry-Run проверяем генерацию аргументов и списков без загрузки драйвера WinDivert
	if settings.DryRunMode {
		_, args, err := dpi.PrepareCommand(c.zapretDir(), c.runtimeDir, spec)
		if err != nil {
			return err
		}
		c.localRunner.AppendLog("info", "dpi", fmt.Sprintf("[Dry-Run] Стратегия DPI «%s» проверена (%d аргументов)", spec.PresetID, len(args)))
		return nil
	}

	var usedSvc bool
	if !service.IsCurrentProcessAdmin() {
		if err := c.svcClient.EnsureReady(ctx, c.serviceExe, settings.ServiceAutostart); err != nil {
			return fmt.Errorf("для загрузки драйвера DPI (WinDivert) нужна служба DeffronConnectService или права Админа: %w", err)
		}
		c.usedService = true
		if _, err := c.svcClient.StartDPI(ctx, spec); err != nil {
			return err
		}
		usedSvc = true
	} else {
		if _, err := c.localDPI.Start(spec); err != nil {
			return err
		}
		j, err := c.journal.Load()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(err, c.localDPI.Stop())
		}
		if j == nil {
			j = &netguard.GuardJournal{}
		}
		j.DPIActive = true
		j.WinwsExePath = filepath.Join(c.zapretDir(), "bin", "winws.exe")
		if err := c.journal.Save(j); err != nil {
			return errors.Join(err, c.localDPI.Stop())
		}
	}

	c.mu.Lock()
	c.usingServiceDPI = usedSvc
	c.mu.Unlock()
	return nil
}

// Only stop the runner we started. The service and its drivers may be shared.
func (c *Controller) stopDPILocked(ctx context.Context) error {
	c.mu.Lock()
	wasSvc := c.usingServiceDPI
	c.mu.Unlock()
	var journalErr error
	if wasSvc {
		if err := c.svcClient.StopDPI(ctx); err != nil && !errors.Is(err, service.ErrServiceStopped) {
			return err
		}
		c.mu.Lock()
		c.usingServiceDPI = false
		c.mu.Unlock()
	} else if c.localDPI.Status().Running {
		if err := c.localDPI.Stop(); err != nil {
			return err
		}
		if j, err := c.journal.Load(); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				journalErr = err
			}
		} else {
			j.DPIActive = false
			if !j.ProxyActive && !j.TunActive {
				journalErr = c.journal.Clear()
			} else {
				journalErr = c.journal.Save(j)
			}
		}
	}
	return errors.Join(journalErr, c.setDPIEnabledLocked(false))
}

func (c *Controller) buildDPILaunchSpec(ctx context.Context, settings model.AppSettings) (dpi.LaunchSpec, error) {
	preset := strings.TrimSpace(settings.DPI.Preset)
	if preset == "" {
		preset = "general"
	}
	gf := strings.TrimSpace(settings.DPI.GameFilter)
	if gf == "" {
		gf = "all"
	}
	ipm := strings.TrimSpace(settings.DPI.IPSetMode)
	if ipm == "" {
		ipm = "loaded"
	}

	var excludeIPs []string
	if !settings.DPI.ApplyToVPNServers {
		if prof, _ := c.store.ActiveProfile(); prof != nil {
			var err error
			excludeIPs, err = serverExclusions(ctx, prof.Nodes, settings.DirectDNS, settings.DryRunMode)
			if err != nil {
				return dpi.LaunchSpec{}, err
			}
		}
	}

	return dpi.LaunchSpec{
		PresetID:             preset,
		GameFilter:           gf,
		IPSetMode:            ipm,
		CustomDomains:        settings.DPI.CustomDomains,
		ExcludeServerIPs:     excludeIPs,
		PhysicalIfIdx:        dpi.DetectPhysicalInterfaceIndex(),
		CategoriesConfigured: true,
		EnableGames:          settings.DPI.EnableGames,
		EnableDiscord:        settings.DPI.EnableDiscord,
		EnableYouTube:        settings.DPI.EnableYouTube,
		EnableWeb:            settings.DPI.EnableWeb,
		AutoFixFoolingTS:     settings.DPI.AutoFixFoolingTS,
		RuleOverrides:        settings.RuleOverrides,
	}, nil
}
