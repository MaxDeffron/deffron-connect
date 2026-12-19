package app

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/dpi"
	"myvpn/internal/engine"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
	"myvpn/internal/openvpn"
	"myvpn/internal/service"
)

// Controller связывает хранилище, генератор конфига, монитор OpenVPN, службу/раннер, Clash API и Self-Heal.
type Controller struct {
	opMu        sync.Mutex
	mu          sync.Mutex
	rootDir     string
	dataDir     string
	runtimeDir  string
	singBoxExe  string
	serviceExe  string
	store       *Store
	journal     *netguard.JournalStore
	localRunner *engine.Runner
	localDPI    *dpi.Runner
	svcClient   *service.Client
	ovpnWatcher *openvpn.Watcher

	state            model.ConnectionState
	shuttingDown     bool
	usingServiceCore bool
	usingServiceDPI  bool
	startedAt        *time.Time
	lastError        string
	healNotice       string
	traffic          model.TrafficSample
	cachedExitIP     ExternalIPInfo
	probeExitIP      exitIPProbe
	activeExitIP     *exitIPCheck
	exitIPGeneration uint64
	exitIPNode       string
	streamCancel     context.CancelFunc
}

func NewController(rootDir string) (*Controller, error) {
	store, err := NewStore(filepath.Join(rootDir, "data"))
	if err != nil {
		return nil, err
	}
	c := newController(rootDir, store)
	settings := store.GetSettings()
	if settings.DryRunMode {
		return c, nil
	}

	if rep := netguard.StartupSelfHeal(c.journal, c.singBoxExe); rep.Triggered {
		c.healNotice = strings.Join(rep.Actions, "; ")
		c.localRunner.AppendLog("warn", "client", "Self-Heal при старте: "+c.healNotice)
	}
	_ = service.SyncAppAutostartRegistry(settings.LaunchOnStartup)
	c.SyncOpenVPNWatcher()
	go func() {
		time.Sleep(2 * time.Second)
		c.AutoRefreshStaleProfiles()
	}()
	return c, nil
}

// newController только собирает зависимости, без обращения к ОС и фоновых задач.
func newController(rootDir string, store *Store) *Controller {
	dataDir := filepath.Join(rootDir, "data")
	c := &Controller{
		rootDir:     rootDir,
		dataDir:     dataDir,
		runtimeDir:  filepath.Join(dataDir, "runtime"),
		singBoxExe:  filepath.Join(rootDir, "bin", "sing-box.exe"),
		serviceExe:  filepath.Join(rootDir, "bin", "myvpn-service.exe"),
		store:       store,
		journal:     netguard.NewJournalStore(dataDir),
		svcClient:   service.NewClient(dataDir),
		ovpnWatcher: openvpn.NewWatcher(),
		state:       model.StateDisconnected,
		probeExitIP: probeExitIP,
	}
	c.localRunner = engine.NewRunner(c.singBoxExe, c.runtimeDir, c.onLocalCoreExited)
	c.localDPI = dpi.NewRunner(filepath.Join(rootDir, "bin", "zapret"), c.runtimeDir)
	return c
}

func (c *Controller) Store() *Store { return c.store }

func (c *Controller) clash() *engine.ClashClient {
	s := c.store.GetSettings()
	return engine.NewClashClient(s.ClashAPIPort, s.ClashAPISecret)
}

// SyncOpenVPNWatcher синхронизирует фоновый монитор адаптера OpenVPN при смене настроек или старте.
func (c *Controller) SyncOpenVPNWatcher() *configgen.OpenVPNRuntimeState {
	return c.ovpnWatcher.SyncState(c.store.GetSettings, func(st *configgen.OpenVPNRuntimeState) {
		c.mu.Lock()
		isConnected := c.state == model.StateConnected && !c.shuttingDown
		c.mu.Unlock()

		if st.AdapterUp {
			c.localRunner.AppendLog("info", "client", fmt.Sprintf("Подхвачен адаптер OpenVPN «%s» (маршрутов: %d)", st.InterfaceName, len(st.RoutesCIDR)))
		} else {
			c.localRunner.AppendLog("info", "client", "Адаптер OpenVPN отключился, возврат к стандартным маршрутам")
		}
		if isConnected {
			go c.reconnectIfConnected(context.Background())
		}
	})
}

func (c *Controller) buildConfigBytesFromState(settings model.AppSettings, ovpnState *configgen.OpenVPNRuntimeState) ([]byte, error) {
	prof, selectedTag := c.store.ActiveProfile()
	if prof == nil || len(prof.Nodes) == 0 {
		return nil, fmt.Errorf("сначала добавьте подписку или хотя бы один сервер")
	}
	return configgen.BuildJSON(configgen.BuildInput{
		Settings:        settings,
		Nodes:           prof.Nodes,
		SelectedNodeTag: selectedTag,
		CacheFilePath:   filepath.Join(c.runtimeDir, "cache.db"),
		OpenVPNState:    ovpnState,
	})
}

// Connect запускает (или бесшовно перезапускает) VPN.
func (c *Controller) Connect(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.connectLocked(ctx)
}

// Отложенная смена настроек или адаптера не должна отменять ручное отключение.
func (c *Controller) reconnectIfConnected(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if !c.isConnected() {
		return nil
	}
	return c.connectLocked(ctx)
}

func (c *Controller) isConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == model.StateConnected && !c.shuttingDown
}

func (c *Controller) connectLocked(ctx context.Context) error {
	settings := c.store.GetSettings()
	c.mu.Lock()
	if c.shuttingDown {
		c.mu.Unlock()
		return nil
	}
	wasSvc := c.usingServiceCore
	wasConnected := c.state == model.StateConnected
	if !wasConnected {
		c.resetExitIPLocked()
		c.state = model.StateConnecting
	}
	c.lastError = ""
	c.mu.Unlock()

	var ovpnState *configgen.OpenVPNRuntimeState
	if settings.OpenVPN.Enabled && !settings.DryRunMode {
		ovpnState = c.SyncOpenVPNWatcher()
	}
	cfgBytes, err := c.buildConfigBytesFromState(settings, ovpnState)
	if err == nil {
		err = c.localRunner.ValidateConfig(cfgBytes)
	}
	if err != nil {
		// Действующий сеанс ещё не трогали. Оставляем доступной кнопку отключения.
		if wasConnected {
			c.mu.Lock()
			c.lastError = err.Error()
			c.mu.Unlock()
			c.localRunner.AppendLog("error", "client", err.Error())
		} else {
			c.failState(err)
		}
		return err
	}

	if settings.DryRunMode {
		c.localRunner.AppendLog("info", "client", "[Dry-Run] Конфиг успешно прошёл sing-box check (сеть не изменялась)")
		c.mu.Lock()
		if !wasConnected {
			c.state = model.StateDisconnected
		}
		c.mu.Unlock()
		return nil
	}

	c.mu.Lock()
	if wasConnected {
		c.resetExitIPLocked()
	}
	c.state = model.StateConnecting
	c.mu.Unlock()

	needsTUN := settings.Mode == model.ModeTUN || settings.Mode == model.ModeTUNAndProxy
	needsSysProxy := settings.Mode == model.ModeSystemProxy || settings.Mode == model.ModeTUNAndProxy

	var usedService bool
	if needsTUN && !service.IsCurrentProcessAdmin() {
		// При переходе из System Proxy в TUN сначала освобождаем локальные порты 20808/29090 у localRunner
		_ = c.localRunner.Stop()
		if err := c.svcClient.EnsureReady(ctx, c.serviceExe, settings.ServiceAutostart); err != nil {
			c.failState(fmt.Errorf("для режима TUN нужна служба или права Админа: %w", err))
			return err
		}
		if _, err := c.svcClient.StartCore(ctx, cfgBytes); err != nil {
			c.failState(err)
			return err
		}
		usedService = true
	} else {
		// При переходе из TUN (служба) в System Proxy сначала останавливаем sing-box внутри службы, чтобы не было bind: address already in use
		if wasSvc || service.QueryOSServiceStatus().Running {
			_ = c.svcClient.StopCore(ctx)
		}
		pid, err := c.localRunner.Start(cfgBytes)
		if err != nil {
			c.failState(err)
			return err
		}
		j, _ := c.journal.Load()
		if j == nil {
			j = &netguard.GuardJournal{}
		}
		j.TunActive = needsTUN
		j.SingBoxExePath = c.singBoxExe
		j.SingBoxPID = pid
		_ = c.journal.Save(j)
	}

	if needsSysProxy {
		var bypassExtra []string
		if settings.OpenVPN.Enabled && ovpnState != nil {
			for _, s := range append(ovpnState.DNSSuffixes, settings.OpenVPN.CustomDomains...) {
				s = strings.TrimPrefix(strings.TrimSpace(s), ".")
				if s != "" {
					bypassExtra = append(bypassExtra, "*."+s, s)
				}
			}
		}
		if err := netguard.EnableSystemProxy(c.journal, settings.MixedPort, bypassExtra); err != nil {
			c.localRunner.AppendLog("warn", "client", "Не удалось включить системный прокси: "+err.Error())
		}
	} else {
		_, _ = netguard.DisableSystemProxy(c.journal, false)
	}

	now := time.Now()
	c.mu.Lock()
	c.state = model.StateConnected
	c.usingServiceCore = usedService
	if c.startedAt == nil {
		c.startedAt = &now
	}
	c.startStreamsLocked()
	c.mu.Unlock()
	return nil
}

// Disconnect чисто останавливает ядро и откатывает системный прокси.
func (c *Controller) Disconnect(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.disconnectLocked(ctx)
}

func (c *Controller) disconnectLocked(ctx context.Context) error {
	dryRun := c.store.GetSettings().DryRunMode
	c.mu.Lock()
	c.resetExitIPLocked()
	if dryRun && !c.usingServiceCore && c.startedAt == nil {
		c.state = model.StateDisconnected
		c.lastError = ""
		c.mu.Unlock()
		return nil
	}
	c.state = model.StateStopping
	if c.streamCancel != nil {
		c.streamCancel()
		c.streamCancel = nil
	}
	wasSvc := c.usingServiceCore
	c.mu.Unlock()

	if wasSvc {
		_ = c.svcClient.StopCore(ctx)
	}
	_ = c.localRunner.Stop()
	_, _ = netguard.DisableSystemProxy(c.journal, false)
	if j, err := c.journal.Load(); err == nil && j != nil {
		j.TunActive = false
		if !j.ProxyActive && !j.DPIActive {
			_ = c.journal.Clear()
		} else {
			_ = c.journal.Save(j)
		}
	}

	c.mu.Lock()
	c.state = model.StateDisconnected
	c.lastError = ""
	c.usingServiceCore = false
	c.startedAt = nil
	c.traffic = model.TrafficSample{}
	c.mu.Unlock()
	return nil
}

func (c *Controller) EmergencyReset(ctx context.Context, dryRun bool) netguard.HealReport {
	if dryRun {
		return netguard.EmergencyReset(c.journal, c.singBoxExe, true)
	}
	c.ovpnWatcher.Stop()
	_ = c.Disconnect(ctx)
	_ = c.StopDPI(ctx)
	if svcSt := service.QueryOSServiceStatus(); svcSt.Running {
		if rep, err := c.svcClient.Heal(ctx, false); err == nil && rep != nil {
			_, _ = netguard.DisableSystemProxy(c.journal, true)
			return *rep
		}
	}
	return netguard.EmergencyReset(c.journal, c.singBoxExe, false)
}

func (c *Controller) Status(ctx context.Context) model.RuntimeStatus {
	activeID, selectedTag := c.store.Selection()
	settings := c.store.GetSettings()
	var svcSt model.ServiceStatus
	if !settings.DryRunMode {
		svcSt = service.QueryOSServiceStatus()
	}
	ovpnCur := c.ovpnWatcher.CurrentState()
	dpiCur := c.currentDPIStatus(ctx, svcSt.Running)
	version := c.localRunner.SingBoxVersion()

	c.mu.Lock()
	st := model.RuntimeStatus{
		State:           c.state,
		ActiveProfileID: activeID,
		SelectedNodeTag: selectedTag,
		Mode:            settings.Mode,
		StartedAt:       c.startedAt,
		LastError:       c.lastError,
		Traffic:         c.traffic,
		Service:         svcSt,
		OpenVPN: model.OpenVPNLiveInfo{
			Enabled:       settings.OpenVPN.Enabled,
			AdapterUp:     ovpnCur.AdapterUp,
			InterfaceName: ovpnCur.InterfaceName,
			RoutesCount:   len(ovpnCur.RoutesCIDR),
			DNSServers:    ovpnCur.DNSServers,
			DNSSuffixes:   ovpnCur.DNSSuffixes,
		},
		DPI:               dpiCur,
		SingBoxVersion:    version,
		SelfHealTriggered: c.healNotice,
	}
	connected := c.state == model.StateConnected
	ipGeneration := c.exitIPGeneration
	c.mu.Unlock()

	if connected {
		if now, err := c.clash().GetNowNode(ctx, configgen.TagProxySelect); err == nil {
			if now == configgen.TagAutoBest {
				if autoNow, err2 := c.clash().GetNowNode(ctx, configgen.TagAutoBest); err2 == nil && autoNow != "" {
					now = "auto (" + autoNow + ")"
				}
			}
			c.observeExitNode(ipGeneration, now)
			st.CurrentResolved = now
		}
	}
	return st
}

func (c *Controller) RecentLogs(ctx context.Context) []model.LogEntry {
	c.mu.Lock()
	useSvc := c.usingServiceCore || c.usingServiceDPI
	c.mu.Unlock()
	if useSvc {
		if ds, err := c.svcClient.Status(ctx); err == nil && len(ds.RecentLogs) > 0 {
			return append(ds.RecentLogs, c.localRunner.RecentLogs()...)
		}
	}
	return append(c.localRunner.RecentLogs(), c.localDPI.RecentLogs()...)
}

func (c *Controller) InstallService() error {
	cmd := "install"
	if c.store.GetSettings().ServiceAutostart {
		cmd = "install-auto"
	}
	return service.RunElevatedServiceCommand(c.serviceExe, cmd)
}

func (c *Controller) UninstallService(ctx context.Context) error {
	_ = c.Disconnect(ctx)
	_ = c.StopDPI(ctx)
	return service.RunElevatedServiceCommand(c.serviceExe, "uninstall")
}

// ApplyStartupPreferences синхронизирует автозапуск клиента в реестре HKCU и режим старта службы Windows (Manual vs Automatic).
func (c *Controller) ApplyStartupPreferences(prev, next model.AppSettings) error {
	if next.DryRunMode {
		return nil
	}
	if prev.LaunchOnStartup != next.LaunchOnStartup || prev.DryRunMode {
		if err := service.SyncAppAutostartRegistry(next.LaunchOnStartup); err != nil {
			return err
		}
	}
	if prev.ServiceAutostart != next.ServiceAutostart && service.QueryOSServiceStatus().Installed {
		modeCmd := "set-manual"
		if next.ServiceAutostart {
			modeCmd = "set-auto"
		}
		if err := service.RunElevatedServiceCommand(c.serviceExe, modeCmd); err != nil {
			return err
		}
	}
	return nil
}

// ShutdownApp чисто останавливает VPN, DPI, системный прокси и (если выключен фоновый автозапуск службы) гасит саму службу.
// Вызывается как при закрытии окна приложения, так и при завершении работы / перезагрузке Windows.
func (c *Controller) ShutdownApp(ctx context.Context) {
	c.mu.Lock()
	c.shuttingDown = true
	c.resetExitIPLocked()
	c.mu.Unlock()
	c.ovpnWatcher.Stop()

	c.opMu.Lock()
	if c.store.GetSettings().DryRunMode {
		c.opMu.Unlock()
		return
	}
	_ = c.disconnectLocked(ctx)
	c.opMu.Unlock()

	_ = c.StopDPI(ctx)
	if !c.store.GetSettings().ServiceAutostart {
		if service.QueryOSServiceStatus().Running {
			_ = c.svcClient.QuitService(ctx)
		}
	}
}

func (c *Controller) failState(err error) {
	c.mu.Lock()
	c.state = model.StateError
	c.lastError = err.Error()
	c.mu.Unlock()
	c.localRunner.AppendLog("error", "client", err.Error())
}

func (c *Controller) onLocalCoreExited(err error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	// Запоздавшее уведомление от предыдущего процесса не должно сбрасывать
	// системный прокси и журнал уже запущенного сеанса.
	if running, _ := c.localRunner.IsRunning(); running {
		return
	}
	c.mu.Lock()
	if c.usingServiceCore || c.state != model.StateConnected {
		c.mu.Unlock()
		return
	}
	if c.streamCancel != nil {
		c.streamCancel()
		c.streamCancel = nil
	}
	c.state = model.StateDisconnected
	c.startedAt = nil
	c.resetExitIPLocked()
	c.traffic = model.TrafficSample{}
	if err != nil {
		c.state = model.StateError
		c.lastError = err.Error()
	}
	c.mu.Unlock()
	_, _ = netguard.DisableSystemProxy(c.journal, false)
	if j, jErr := c.journal.Load(); jErr == nil && j != nil {
		j.TunActive = false
		if !j.ProxyActive && !j.DPIActive {
			_ = c.journal.Clear()
		} else {
			_ = c.journal.Save(j)
		}
	}
}
