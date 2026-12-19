package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/engine"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
	"myvpn/internal/openvpn"
	"myvpn/internal/service"
)

// Controller связывает хранилище, генератор конфига, монитор OpenVPN (utun), LaunchDaemon/раннер, Clash API и Self-Heal на macOS.
type Controller struct {
	opMu        sync.Mutex
	mu          sync.Mutex
	binDir      string
	dataDir     string
	runtimeDir  string
	singBoxBin  string
	daemonBin   string
	store       *Store
	journal     *netguard.JournalStore
	localRunner *engine.Runner
	svcClient   *service.Client
	ovpnWatcher *openvpn.Watcher

	state            model.ConnectionState
	shuttingDown     bool
	usingServiceCore bool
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
	return NewControllerWithPaths(filepath.Join(rootDir, "bin"), filepath.Join(rootDir, "data"))
}

func NewControllerWithPaths(binDir, dataDir string) (*Controller, error) {
	store, err := NewStore(dataDir)
	if err != nil {
		return nil, err
	}
	c := newController(binDir, dataDir, store)
	settings := store.GetSettings()
	if settings.DryRunMode {
		return c, nil
	}
	_, _ = service.EnsureIPCToken(dataDir)
	// Если демон уже запущен и держит активный TUN (например UI перезапустили), подхватываем статус без сброса сети!
	if ds, err := c.svcClient.Status(context.Background()); err == nil && ds.Running {
		c.state = model.StateConnected
		c.usingServiceCore = true
		if ds.StartedAtUnix > 0 {
			t := time.Unix(ds.StartedAtUnix, 0)
			c.startedAt = &t
		}
		c.startStreamsLocked()
	} else if rep := netguard.StartupSelfHeal(c.journal, c.singBoxBin); rep.Triggered {
		c.healNotice = strings.Join(rep.Actions, "; ")
		c.localRunner.AppendLog("warn", "client", "Self-Heal при старте: "+c.healNotice)
	}

	_ = service.SyncMacLaunchAgent(settings.LaunchOnStartup)
	c.SyncOpenVPNWatcher()
	go func() {
		time.Sleep(2 * time.Second)
		c.AutoRefreshStaleProfiles()
	}()
	return c, nil
}

// newController собирает зависимости без запуска демона и фоновых задач.
func newController(binDir, dataDir string, store *Store) *Controller {
	runtimeDir := filepath.Join(dataDir, "runtime")
	singBoxName := "sing-box"
	daemonName := "myvpn-daemon"
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(filepath.Join(binDir, "sing-box.exe")); err == nil {
			singBoxName = "sing-box.exe"
		}
	}
	singBoxBin := filepath.Join(binDir, singBoxName)
	daemonBin := filepath.Join(binDir, daemonName)

	journal := netguard.NewJournalStore(dataDir)

	c := &Controller{
		binDir:      binDir,
		dataDir:     dataDir,
		runtimeDir:  runtimeDir,
		singBoxBin:  singBoxBin,
		daemonBin:   daemonBin,
		store:       store,
		journal:     journal,
		svcClient:   service.NewClient(dataDir),
		ovpnWatcher: openvpn.NewWatcher(),
		state:       model.StateDisconnected,
		probeExitIP: probeExitIP,
	}
	c.localRunner = engine.NewRunner(singBoxBin, runtimeDir, c.onLocalCoreExited)
	return c
}

func (c *Controller) Store() *Store { return c.store }

func (c *Controller) clash() *engine.ClashClient {
	s := c.store.GetSettings()
	return engine.NewClashClient(s.ClashAPIPort, s.ClashAPISecret)
}

// SyncOpenVPNWatcher синхронизирует фоновый монитор интерфейса OpenVPN (utunX) при смене настроек или старте.
func (c *Controller) SyncOpenVPNWatcher() *configgen.OpenVPNRuntimeState {
	return c.ovpnWatcher.SyncState(c.store.GetSettings, func(st *configgen.OpenVPNRuntimeState) {
		c.mu.Lock()
		isConnected := c.state == model.StateConnected && !c.shuttingDown
		c.mu.Unlock()

		if st.AdapterUp {
			c.localRunner.AppendLog("info", "client", fmt.Sprintf("Подхвачен туннель OpenVPN «%s» (маршрутов: %d)", st.InterfaceName, len(st.RoutesCIDR)))
		} else {
			c.localRunner.AppendLog("info", "client", "Туннель OpenVPN отключился, возврат к стандартным маршрутам")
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
	needsTUN := settings.Mode == model.ModeTUN || settings.Mode == model.ModeTUNAndProxy
	cacheDir := c.runtimeDir
	if needsTUN && !settings.DryRunMode && !service.IsCurrentProcessAdmin() {
		cacheDir = filepath.Join(c.dataDir, "runtime-daemon")
	}
	return configgen.BuildJSON(configgen.BuildInput{
		Settings:        settings,
		Nodes:           prof.Nodes,
		SelectedNodeTag: selectedTag,
		CacheFilePath:   filepath.Join(cacheDir, "cache.db"),
		OpenVPNState:    ovpnState,
	})
}

// Connect запускает (или бесшовно перезапускает) VPN на macOS.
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
		// При переходе из System Proxy в TUN сначала освобождаем порты 20808/29090 у локального раннера
		_ = c.localRunner.Stop()
		if err := c.svcClient.EnsureReady(ctx, c.daemonBin, c.binDir, c.dataDir, settings.ServiceAutostart); err != nil {
			c.failState(fmt.Errorf("для создания интерфейса utun на macOS нужен LaunchDaemon: %w", err))
			return err
		}
		if _, err := c.svcClient.StartCore(ctx, cfgBytes, settings.ClashAPIPort, settings.ClashAPISecret); err != nil {
			c.failState(err)
			return err
		}
		usedService = true
	} else {
		// При переходе из TUN (LaunchDaemon) в System Proxy сначала гасим sing-box в демоне, исключая bind: address already in use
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
		j.SingBoxExePath = c.singBoxBin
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
		var proxyErr error
		if usedService || service.QueryOSServiceStatus().Running {
			proxyErr = c.svcClient.SetSystemProxy(ctx, true, settings.MixedPort, bypassExtra, false)
		} else {
			proxyErr = netguard.EnableSystemProxy(c.journal, settings.MixedPort, bypassExtra)
		}
		if proxyErr != nil {
			c.localRunner.AppendLog("warn", "client", "Не удалось включить системный прокси macOS: "+proxyErr.Error())
		}
	} else {
		if usedService || service.QueryOSServiceStatus().Running {
			_ = c.svcClient.SetSystemProxy(ctx, false, 0, nil, false)
		} else {
			_, _ = netguard.DisableSystemProxy(c.journal, false)
		}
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

// Disconnect чисто останавливает ядро и откатывает системный прокси macOS.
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

	svcRunning := service.QueryOSServiceStatus().Running
	if wasSvc || svcRunning {
		_ = c.svcClient.StopCore(ctx)
	}
	_ = c.localRunner.Stop()
	if svcRunning {
		if err := c.svcClient.SetSystemProxy(ctx, false, 0, nil, false); err != nil {
			_, _ = netguard.DisableSystemProxy(c.journal, false)
		}
	} else {
		_, _ = netguard.DisableSystemProxy(c.journal, false)
	}
	if j, jErr := c.journal.Load(); jErr == nil && j != nil {
		j.TunActive = false
		if !j.ProxyActive {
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
		return netguard.EmergencyReset(c.journal, c.singBoxBin, true)
	}
	c.ovpnWatcher.Stop()
	_ = c.Disconnect(ctx)
	if svcSt := service.QueryOSServiceStatus(); svcSt.Running {
		if rep, err := c.svcClient.Heal(ctx, false); err == nil && rep != nil {
			_, _ = netguard.DisableSystemProxy(c.journal, true)
			return *rep
		}
	}
	return netguard.EmergencyReset(c.journal, c.singBoxBin, false)
}

func (c *Controller) Status(ctx context.Context) model.RuntimeStatus {
	activeID, selectedTag := c.store.Selection()
	settings := c.store.GetSettings()
	var svcSt model.ServiceStatus
	if !settings.DryRunMode {
		svcSt = service.QueryOSServiceStatus()
	}
	ovpnCur := c.ovpnWatcher.CurrentState()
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
	useSvc := c.usingServiceCore
	c.mu.Unlock()
	if useSvc {
		if ds, err := c.svcClient.Status(ctx); err == nil && len(ds.RecentLogs) > 0 {
			return append(ds.RecentLogs, c.localRunner.RecentLogs()...)
		}
	}
	return c.localRunner.RecentLogs()
}

func (c *Controller) InstallService() error {
	instCmd := "install"
	if c.store.GetSettings().ServiceAutostart {
		instCmd = "install-auto"
	}
	return service.RunElevatedServiceCommand(c.daemonBin, c.binDir, c.dataDir, instCmd)
}

func (c *Controller) UninstallService(ctx context.Context) error {
	_ = c.Disconnect(ctx)
	return service.RunElevatedServiceCommand(c.daemonBin, c.binDir, c.dataDir, "uninstall")
}

func (c *Controller) ApplyStartupPreferences(prev, next model.AppSettings) error {
	if next.DryRunMode {
		return nil
	}
	if prev.LaunchOnStartup != next.LaunchOnStartup || prev.DryRunMode {
		if err := service.SyncMacLaunchAgent(next.LaunchOnStartup); err != nil {
			return err
		}
	}
	if prev.ServiceAutostart != next.ServiceAutostart && service.QueryOSServiceStatus().Installed {
		instCmd := "install"
		if next.ServiceAutostart {
			instCmd = "install-auto"
		}
		if err := service.RunElevatedServiceCommand(c.daemonBin, c.binDir, c.dataDir, instCmd); err != nil {
			return err
		}
	}
	return nil
}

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

	if !c.store.GetSettings().ServiceAutostart {
		service.DisarmDaemonWakeFile(c.dataDir)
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
		if !j.ProxyActive {
			_ = c.journal.Clear()
		} else {
			_ = c.journal.Save(j)
		}
	}
}
