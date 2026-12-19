package app

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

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

// StartDPI запускает (или перезапускает с новой стратегией) модуль обхода DPI через MyVPNService или права админа.
func (c *Controller) StartDPI(ctx context.Context) error {
	settings := c.store.GetSettings()
	spec := c.buildDPILaunchSpec(settings)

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
			return fmt.Errorf("для загрузки драйвера DPI (WinDivert) нужна служба MyVPNService или права Админа: %w", err)
		}
		if _, err := c.svcClient.StartDPI(ctx, spec); err != nil {
			// Если установлена старая версия службы без маршрута /v1/dpi/start — обновляем её 1 раз
			if strings.Contains(err.Error(), "404") {
				instCmd := "install"
				if settings.ServiceAutostart {
					instCmd = "install-auto"
				}
				if instErr := service.RunElevatedServiceCommand(c.serviceExe, instCmd); instErr == nil {
					_, err = c.svcClient.StartDPI(ctx, spec)
				}
			}
			if err != nil {
				return err
			}
		}
		usedSvc = true
	} else {
		if _, err := c.localDPI.Start(spec); err != nil {
			return err
		}
		j, _ := c.journal.Load()
		if j == nil {
			j = &netguard.GuardJournal{}
		}
		j.DPIActive = true
		j.WinwsExePath = filepath.Join(c.zapretDir(), "bin", "winws.exe")
		_ = c.journal.Save(j)
	}

	settings.DPI.Enabled = true
	_ = c.store.UpdateSettings(settings)

	c.mu.Lock()
	c.usingServiceDPI = usedSvc
	isConnected := c.state == model.StateConnected
	c.mu.Unlock()

	if isConnected {
		_ = c.Connect(ctx)
	}
	return nil
}

// StopDPI останавливает winws.exe и полностью выгружает драйвер WinDivert из ядра Windows.
func (c *Controller) StopDPI(ctx context.Context) error {
	c.mu.Lock()
	wasSvc := c.usingServiceDPI
	c.usingServiceDPI = false
	isConnected := c.state == model.StateConnected
	c.mu.Unlock()

	if wasSvc || service.QueryOSServiceStatus().Running {
		_ = c.svcClient.StopDPI(ctx)
	}
	_ = c.localDPI.Stop()
	if j, err := c.journal.Load(); err == nil && j != nil {
		j.DPIActive = false
		if !j.ProxyActive && !j.TunActive {
			_ = c.journal.Clear()
		} else {
			_ = c.journal.Save(j)
		}
	}

	settings := c.store.GetSettings()
	if settings.DPI.Enabled {
		settings.DPI.Enabled = false
		_ = c.store.UpdateSettings(settings)
		if isConnected {
			_ = c.Connect(ctx)
		}
	}
	return nil
}

// currentDPIStatus возвращает актуальное состояние модуля DPI (локального или в службе).
func (c *Controller) currentDPIStatus(ctx context.Context, svcRunning bool) model.DPILiveInfo {
	c.mu.Lock()
	useSvc := c.usingServiceDPI
	c.mu.Unlock()

	if useSvc || svcRunning {
		if ds, err := c.svcClient.Status(ctx); err == nil && (ds.DPI.Running || useSvc) {
			ds.DPI.Available = c.localDPI.IsAvailable()
			return ds.DPI
		}
	}
	return c.localDPI.Status()
}

func (c *Controller) buildDPILaunchSpec(settings model.AppSettings) dpi.LaunchSpec {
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
		excludeIPs = c.collectActiveVPNServerIPs()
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
	}
}

func (c *Controller) collectActiveVPNServerIPs() []string {
	prof, _ := c.store.ActiveProfile()
	if prof == nil {
		return nil
	}
	seenHost := map[string]bool{}
	var ips []string
	for _, n := range prof.Nodes {
		h := strings.TrimSpace(n.Server)
		if h == "" || seenHost[h] {
			continue
		}
		seenHost[h] = true
		if parsed := net.ParseIP(h); parsed != nil {
			if ip4 := parsed.To4(); ip4 != nil {
				ips = append(ips, ip4.String())
			}
			continue
		}
		// Быстрый неблокирующий резолв с коротким таймаутом для доменных VPN-серверов (до первых 10 уникальных хостов)
		if len(seenHost) <= 10 {
			rctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
			addrs, err := net.DefaultResolver.LookupIP(rctx, "ip4", h)
			cancel()
			if err == nil {
				for _, a := range addrs {
					if ip4 := a.To4(); ip4 != nil {
						ips = append(ips, ip4.String())
					}
				}
			}
		}
	}
	return ips
}
