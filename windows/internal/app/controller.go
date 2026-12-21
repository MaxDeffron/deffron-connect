package app

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	localRunner coreRunner
	localDPI    *dpi.Runner
	svcClient   serviceClient
	isAdmin     func() bool
	ovpnWatcher *openvpn.Watcher

	// The operation lock protects process and proxy ownership across I/O.
	usedService bool // retained after disconnect so a manual helper can exit with the UI
	corePID     int
	proxyPort   uint16
	setProxy    func(context.Context, uint16, []string, bool) error
	launchDPI   func(context.Context, model.AppSettings) error

	// mu protects the status snapshot, including late replies from the daemon.
	sessionID          uint64
	failover           failoverRuntime
	serviceGuard       bool
	openVPNGuard       model.OpenVPNGuardInfo
	servicePending     bool
	protectionExpected bool
	lastServiceCheck   time.Time
	shutdownDone       chan struct{}
	coreWarning        string
	proxyWarning       string
	state              model.ConnectionState
	shuttingDown       bool
	usingServiceCore   bool
	usingServiceDPI    bool
	startedAt          *time.Time
	lastError          string
	healNotice         string
	traffic            model.TrafficSample
	cachedExitIP       ExternalIPInfo
	probeExitIP        exitIPProbe
	activeExitIP       *exitIPCheck
	exitIPGeneration   uint64
	exitIPNode         string
	streamCancel       context.CancelFunc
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

	if !c.resumeService(settings) {
		if rep := netguard.StartupSelfHeal(c.journal, c.singBoxExe); rep.Triggered {
			c.healNotice = strings.Join(rep.Actions, "; ")
			c.localRunner.AppendLog("warn", "client", "Self-Heal при старте: "+c.healNotice)
		}
	}
	_ = service.SyncAppAutostartRegistry(settings.LaunchOnStartup)
	st := c.SyncOpenVPNWatcher()
	c.mu.Lock()
	if !c.usingServiceCore || c.openVPNGuard.SnapshotID != "" {
		c.ovpnWatcher.Applied(st)
		c.ovpnWatcher.CheckGuard(c.openVPNGuard.SnapshotID)
	}
	c.mu.Unlock()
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
		isAdmin:     service.IsCurrentProcessAdmin,
		ovpnWatcher: openvpn.NewWatcher(openvpn.DetectLiveOpenVPN),
		state:       model.StateDisconnected,
		probeExitIP: probeExitIP,
	}
	c.setProxy = c.setSystemProxy
	c.launchDPI = c.launchDPILocked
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
	return c.ovpnWatcher.SyncState(c.store.GetSettings, c.onOpenVPNChange)
}

// Wait for a pending connect (including UAC) instead of dropping adapter
// changes during StateConnecting. A manual disconnect always wins.
func (c *Controller) onOpenVPNChange(ctx context.Context, st *configgen.OpenVPNRuntimeState) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if ctx.Err() != nil || !c.ovpnWatcher.Pending(st) {
		return nil
	}
	if !c.isConnected() {
		// No live core. Connect always obtains a fresh snapshot.
		c.ovpnWatcher.Applied(st)
		return nil
	}
	c.localRunner.AppendLog("info", "client", "Изменились параметры OpenVPN, обновление маршрутов и DNS")
	return c.connectLocked(ctx)
}

func (c *Controller) buildConfigBytesFromState(settings model.AppSettings, ovpnState *configgen.OpenVPNRuntimeState) ([]byte, error) {
	input, err := c.configInput(settings, ovpnState)
	if err != nil {
		return nil, err
	}
	return configgen.BuildJSON(input)
}

func (c *Controller) configInput(settings model.AppSettings, ovpnState *configgen.OpenVPNRuntimeState) (configgen.BuildInput, error) {
	prof, selectedTag := c.store.ActiveProfile()
	if prof == nil || len(prof.Nodes) == 0 {
		return configgen.BuildInput{}, fmt.Errorf("сначала добавьте подписку или хотя бы один сервер")
	}
	if err := validateProtection(settings); err != nil {
		return configgen.BuildInput{}, err
	}
	if !validPorts(settings) {
		return configgen.BuildInput{}, configgen.ErrPortConflict
	}
	return configgen.BuildInput{
		Settings:        settings,
		Nodes:           prof.Nodes,
		SelectedNodeTag: selectedTag,
		CacheFilePath:   filepath.Join(c.runtimeDir, "cache.db"),
		OpenVPNState:    ovpnState,
	}, nil
}

// Connect запускает (или бесшовно перезапускает) VPN.
func (c *Controller) Connect(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.connectLocked(ctx)
}

// Отложенная смена настроек или адаптера не должна отменять ручное отключение.
func (c *Controller) reconnectIfConnected(ctx context.Context, expectedSession ...uint64) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	stale := len(expectedSession) > 0 && expectedSession[0] != c.sessionID
	c.mu.Unlock()
	if stale || !c.isConnected() {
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
	wasSvc := c.usingServiceCore || c.serviceGuard || c.servicePending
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
	input, err := c.configInput(settings, ovpnState)
	var cfgBytes []byte
	if err == nil {
		cfgBytes, err = configgen.BuildJSON(input)
	}
	if err == nil {
		err = c.localRunner.ValidateConfig(cfgBytes)
	}
	needsTUN := settings.Mode == model.ModeTUN || settings.Mode == model.ModeTUNAndProxy
	// A protected tunnel always belongs to the service, even when the
	// WebView happens to be elevated. Losing the UI must not drop the filters.
	useService := needsTUN && !settings.DryRunMode && (settings.ProtectTunnel() || wasSvc || !c.isAdmin())
	if err == nil && useService {
		if err = c.svcClient.EnsureReady(ctx, c.serviceExe, settings.ServiceAutostart); err != nil {
			err = fmt.Errorf("Не удалось подготовить службу туннеля: %w", err)
		}
	}
	if err == nil {
		err = ctx.Err()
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
	if c.shuttingDown {
		c.mu.Unlock()
		return context.Canceled
	}
	c.sessionID++
	c.resetExitIPLocked()
	c.state = model.StateConnecting
	c.mu.Unlock()

	if wasSvc && !useService {
		if err := c.stopServiceSession(ctx); err != nil {
			return c.serviceStopFailed(err)
		}
	} else if !wasSvc && useService {
		if err := c.localRunner.Stop(); err != nil {
			c.failState(err)
			return err
		}
		if err := c.clearCoreJournalLocked(); err != nil {
			return c.endSessionLocked(ctx, err)
		}
	}

	var pid int
	if useService {
		c.usedService = true
		var active *bool
		pid, active, err = c.svcClient.StartCore(ctx, input)
		c.mu.Lock()
		c.servicePending = active == nil && !errors.Is(err, service.ErrServiceStopped)
		if active != nil {
			c.serviceGuard = *active
		} else if errors.Is(err, service.ErrServiceStopped) {
			c.serviceGuard = false
		}
		c.mu.Unlock()
	} else {
		pid, err = c.localRunner.StartValidated(cfgBytes, settings, nil)
	}
	if err != nil {
		if wasSvc && useService && !errors.Is(err, service.ErrServiceStopped) {
			// An IPC error cannot confirm that the previous core stopped.
			return c.serviceStopFailed(err)
		}
		return c.endSessionLocked(ctx, err)
	}

	if !useService {
		c.corePID = pid
		j, loadErr := c.journal.Load()
		if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
			return c.endSessionLocked(ctx, errors.Join(loadErr, c.localRunner.Stop()))
		}
		if j == nil {
			j = &netguard.GuardJournal{}
		}
		j.TunActive = needsTUN
		j.SingBoxExePath = c.singBoxExe
		j.SingBoxPID = pid
		if err := c.journal.Save(j); err != nil {
			return c.endSessionLocked(ctx, errors.Join(err, c.localRunner.Stop()))
		}
	}

	if err := c.configureProxyLocked(ctx, settings, ovpnState, useService); err != nil {
		// Proxy-only mode always uses our local runner.
		return c.endSessionLocked(ctx, errors.Join(err, c.localRunner.Stop()))
	}
	if ovpnState != nil {
		c.ovpnWatcher.Applied(ovpnState)
	}
	now := time.Now()
	c.mu.Lock()
	c.state = model.StateConnected
	c.openVPNGuard = model.OpenVPNGuardInfo{}
	c.usingServiceCore = useService
	c.protectionExpected = settings.ProtectTunnel()
	c.coreWarning = ""
	if c.startedAt == nil {
		c.startedAt = &now
	}
	c.startStreamsLocked()
	c.syncFailoverSelectorsLocked()
	c.mu.Unlock()
	return nil
}

// Disconnect чисто останавливает ядро и откатывает системный прокси.
func (c *Controller) Disconnect(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.disconnectLocked(ctx)
}

// A stopped child can leave an intentional guard in the service. Acknowledge
// its release before clearing ownership, even after a failed start reply.
func (c *Controller) stopServiceSession(ctx context.Context) error {
	if err := c.svcClient.StopCore(ctx); err != nil && !errors.Is(err, service.ErrServiceStopped) {
		return err
	}
	c.mu.Lock()
	c.serviceGuard, c.servicePending = false, false
	c.mu.Unlock()
	return nil
}

func (c *Controller) disconnectLocked(ctx context.Context) error {
	c.mu.Lock()
	c.sessionID++
	c.resetExitIPLocked()
	c.state = model.StateStopping
	wasSvc := c.usingServiceCore || c.serviceGuard || c.servicePending
	c.mu.Unlock()

	if wasSvc {
		if err := c.stopServiceSession(ctx); err != nil {
			return c.serviceStopFailed(err)
		}
	} else if err := c.localRunner.Stop(); err != nil {
		c.failState(err)
		return err
	}
	return c.endSessionLocked(ctx, nil)
}

func (c *Controller) EmergencyReset(ctx context.Context, dryRun bool) netguard.HealReport {
	if dryRun {
		return netguard.EmergencyReset(c.journal, c.singBoxExe, true)
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.ovpnWatcher.Stop()
	_ = c.disconnectLocked(ctx)
	_ = c.stopDPILocked(ctx)
	if svcSt := service.QueryOSServiceStatus(); svcSt.Running {
		if rep, err := c.svcClient.Heal(ctx, false); err == nil && rep != nil {
			c.mu.Lock()
			c.serviceGuard, c.servicePending = false, false
			c.mu.Unlock()
			_ = c.endSessionLocked(ctx, nil)
			_, _ = netguard.DisableSystemProxy(c.journal, true)
			return *rep
		}
	}
	return netguard.EmergencyReset(c.journal, c.singBoxExe, false)
}

func (c *Controller) Status(ctx context.Context) model.RuntimeStatus {
	var svcSt model.ServiceStatus
	dpiCur := c.localDPI.Status()
	if !c.store.GetSettings().DryRunMode {
		svcSt = service.QueryOSServiceStatus()
		if ds := c.pollService(ctx, svcSt.Running, c.svcClient.Status); ds != nil {
			dpiCur = ds.DPI
			dpiCur.Available = c.localDPI.IsAvailable()
		}
	}
	c.mu.Lock()
	connected := c.state == model.StateConnected && c.coreWarning == "" && !c.shuttingDown
	ipGeneration := c.exitIPGeneration
	c.mu.Unlock()

	var resolved string
	if connected {
		if now, err := c.clash().GetNowNode(ctx, configgen.TagProxySelect); err == nil {
			if now == configgen.TagAutoBest {
				if autoNow, err2 := c.clash().GetNowNode(ctx, configgen.TagAutoBest); err2 == nil && autoNow != "" {
					now = "auto (" + autoNow + ")"
				}
			}
			c.observeExitNode(ipGeneration, now)
			resolved = now
		}
	}
	activeID, selectedTag := c.store.Selection()
	settings := c.store.GetSettings()
	ovpnCur, ovpnPending := c.ovpnWatcher.Snapshot()
	version := c.localRunner.SingBoxVersion()

	c.mu.Lock()
	defer c.mu.Unlock()
	// Node selection or a confirmed core exit may have completed during
	// the Clash request. Always return a fresh snapshot.
	if c.state != model.StateConnected || c.coreWarning != "" || c.exitIPNode != resolved {
		resolved = ""
	}
	unknown := c.servicePending || (c.coreWarning == unconfirmedCore && (c.protectionExpected || c.serviceGuard))
	st := model.RuntimeStatus{
		KillSwitchUnknown: unknown,
		KillSwitchActive:  !unknown && c.serviceGuard,
		Failover:          c.failover.status,
		CurrentResolved:   resolved,
		State:             c.state,
		ActiveProfileID:   activeID,
		SelectedNodeTag:   selectedTag,
		Mode:              settings.Mode,
		StartedAt:         c.startedAt,
		LastError:         c.lastError,
		CoreWarning:       c.coreWarning,
		ProxyWarning:      c.proxyWarning,
		Traffic:           c.traffic,
		Service:           svcSt,
		OpenVPN:           openVPNInfo(settings, ovpnCur, ovpnPending, c.serviceGuard, unknown, c.openVPNGuard),
		DPI:               dpiCur,
		SingBoxVersion:    version,
		SelfHealTriggered: c.healNotice,
	}
	if st.Failover.State == "" {
		st.Failover.State = "idle"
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
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.installServiceLocked(c.store.GetSettings().ServiceAutostart)
}

func (c *Controller) installServiceLocked(auto bool) error {
	// An upgrade stops the previous helper. Never interrupt an active
	// tunnel or filter before the user has had a chance to disconnect.
	c.mu.Lock()
	busy, stopping := c.usingServiceCore || c.usingServiceDPI || c.serviceGuard || c.servicePending, c.shuttingDown
	c.mu.Unlock()
	if stopping {
		return errors.New("приложение завершает работу")
	}
	if busy {
		return errors.New("Перед обновлением службы отключите VPN и DPI")
	}
	cmd := "install"
	if auto {
		cmd = "install-auto"
	}
	if err := service.RunElevatedServiceCommand(c.serviceExe, cmd); err != nil {
		return err
	}
	c.usedService = true
	return nil
}

func (c *Controller) UninstallService(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if err := c.disconnectLocked(ctx); err != nil {
		return err
	}
	if err := c.stopDPILocked(ctx); err != nil {
		return err
	}
	if err := service.RunElevatedServiceCommand(c.serviceExe, "uninstall"); err != nil {
		return err
	}
	c.usedService = false
	return nil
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
	if (prev.ServiceAutostart != next.ServiceAutostart || prev.DryRunMode) && service.QueryOSServiceStatus().Installed {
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
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c.mu.Lock()
	if c.shutdownDone == nil {
		c.shuttingDown = true
		c.resetExitIPLocked()
		c.shutdownDone = make(chan struct{})
		go c.shutdown(ctx, c.shutdownDone)
	}
	done := c.shutdownDone
	c.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		// The recovery journal stays intact until cleanup actually succeeds.
	}
}

func (c *Controller) shutdown(ctx context.Context, done chan struct{}) {
	defer close(done)
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.ovpnWatcher.Stop()
	settings := c.store.GetSettings()
	if settings.DryRunMode {
		return
	}
	if err := c.disconnectLocked(ctx); err != nil {
		c.localRunner.AppendLog("warn", "client", err.Error())
	}
	if err := c.stopDPILocked(ctx); err != nil {
		c.localRunner.AppendLog("warn", "client", err.Error())
	}
	if c.usedService && !settings.ServiceAutostart && ctx.Err() == nil {
		// A failed stop or a new session means the helper is still needed.
		ds, err := c.svcClient.Status(ctx)
		if err != nil || ds.Running || ds.DPI.Running || ds.KillSwitchActive {
			return
		}
		if err := c.svcClient.QuitService(ctx); err != nil {
			c.localRunner.AppendLog("warn", "client", err.Error())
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
	c.mu.Unlock()
	_ = c.endSessionLocked(context.Background(), err)
}
