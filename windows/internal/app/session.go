package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/dpi"
	"myvpn/internal/engine"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
	"myvpn/internal/service"
)

type serviceClient interface {
	EnsureReady(context.Context, string, bool) error
	Status(context.Context) (*service.DaemonStatusResponse, error)
	StartCore(context.Context, configgen.BuildInput) (int, *bool, error)
	StopCore(context.Context) error
	StartDPI(context.Context, dpi.LaunchSpec) (int, error)
	StopDPI(context.Context) error
	Heal(context.Context, bool) (*netguard.HealReport, error)
	QuitService(context.Context) error
}

type coreRunner interface {
	ValidateConfig([]byte) error
	StartValidated([]byte, model.AppSettings, engine.SessionGuard) (int, error)
	Stop() error
	IsRunning() (bool, *time.Time)
	AppendLog(string, string, string)
	RecentLogs() []model.LogEntry
	SingBoxVersion() string
}

const unconfirmedCore = "Не удалось проверить состояние ядра VPN"

// On a UI restart, skip orphan recovery while the daemon may still be alive.
// This is a read-only check. It never installs, wakes or elevates the service.
func (c *Controller) resumeService(settings model.AppSettings) bool {
	if status := service.QueryOSServiceStatus(); !status.Running {
		return status.Message != ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	ds, err := c.svcClient.Status(ctx)
	if err != nil {
		if errors.Is(err, service.ErrServiceStopped) {
			return false
		}
		c.servicePending, c.usedService = true, true
		c.state, c.lastError = model.StateError, unconfirmedCore
		return true
	}
	c.usingServiceDPI = ds.DPI.Running
	c.openVPNGuard = ds.OpenVPNGuard
	c.usedService = ds.DPI.Running || ds.KillSwitchActive
	c.serviceGuard = ds.KillSwitchActive
	if !ds.Running {
		if ds.KillSwitchActive {
			c.state = model.StateError
			c.lastError = "Ядро VPN остановлено"
		}
		return false
	}
	j, _ := c.journal.Load()
	if settings.Mode == model.ModeSystemProxy {
		c.servicePending, c.usedService = true, true
		c.state, c.lastError = model.StateError, unconfirmedCore
		return true
	}
	c.state = model.StateConnected
	c.usingServiceCore = true
	c.usedService = true
	c.protectionExpected = settings.ProtectTunnel()
	if c.protectionExpected && !ds.KillSwitchActive {
		c.coreWarning = "Защита Kill Switch недоступна"
	}
	if j != nil && j.ProxyActive && j.OurProxyAddress == fmt.Sprintf("127.0.0.1:%d", settings.MixedPort) {
		c.proxyPort = settings.MixedPort
	} else if settings.Mode == model.ModeTUNAndProxy {
		c.proxyWarning = "Не удалось включить системный прокси: нет записи в журнале"
	}
	if ds.StartedAtUnix > 0 {
		start := time.Unix(ds.StartedAtUnix, 0)
		c.startedAt = &start
	}
	c.startStreamsLocked()
	return true
}

// Read the daemon outside both locks. An older result cannot tear down a new
// session or supersede a more recent health check on the same session.
func (c *Controller) pollService(ctx context.Context, svcRunning bool, read func(context.Context) (*service.DaemonStatusResponse, error)) *service.DaemonStatusResponse {
	c.mu.Lock()
	checkCore := c.usingServiceCore && c.state == model.StateConnected && !c.shuttingDown
	session := c.sessionID
	checkDPI := c.usingServiceDPI
	checkGuard := c.serviceGuard || c.servicePending
	c.mu.Unlock()
	if !checkCore && !checkDPI && !svcRunning && !checkGuard {
		return nil
	}

	start := time.Now()
	probe, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	ds, err := read(probe)
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	if errors.Is(err, service.ErrServiceStopped) {
		ds, err = &service.DaemonStatusResponse{LastError: err.Error()}, nil
	}
	if checkCore {
		c.observeService(ctx, session, start, ds, err)
	} else if checkGuard || (err == nil && ds != nil) {
		c.mu.Lock()
		if c.sessionID == session && !c.shuttingDown && !c.usingServiceCore && (c.state == model.StateError || c.state == model.StateDisconnected) && !start.Before(c.lastServiceCheck) {
			c.lastServiceCheck = start
			if err != nil || ds == nil {
				c.servicePending = true
				c.mu.Unlock()
				return nil
			}
			c.serviceGuard = ds.KillSwitchActive
			c.openVPNGuard = ds.OpenVPNGuard
			c.servicePending = ds.Running
			if (ds.KillSwitchActive || ds.Running) && c.state == model.StateDisconnected {
				c.state = model.StateError
				c.lastError = unconfirmedCore
			}
		}
		c.mu.Unlock()
	}
	if err != nil || ds == nil || (!checkDPI && !ds.DPI.Running) {
		return nil
	}
	return ds
}

func (c *Controller) observeService(ctx context.Context, session uint64, start time.Time, ds *service.DaemonStatusResponse, err error) {
	if err == nil && ds != nil && !ds.Running {
		// Only a confirmed stop needs the operation lock for network cleanup.
		c.opMu.Lock()
		defer c.opMu.Unlock()
	}
	c.mu.Lock()
	if session != c.sessionID || !c.usingServiceCore || c.state != model.StateConnected || c.shuttingDown || start.Before(c.lastServiceCheck) {
		c.mu.Unlock()
		return
	}
	c.lastServiceCheck = start
	if err != nil || ds == nil {
		if c.coreWarning == "" {
			c.resetExitIPLocked()
		}
		c.coreWarning = unconfirmedCore
		c.mu.Unlock()
		return
	}
	recovering := c.coreWarning != ""
	c.openVPNGuard = ds.OpenVPNGuard
	c.serviceGuard = ds.KillSwitchActive
	if ds.Running && ds.KillSwitchActive {
		c.ovpnWatcher.CheckGuard(ds.OpenVPNGuard.SnapshotID)
	}
	c.servicePending = false
	c.coreWarning = ""
	if ds.Running && c.protectionExpected && !ds.KillSwitchActive {
		c.coreWarning = "Защита Kill Switch недоступна"
		c.resetExitIPLocked()
	}
	if !ds.Running {
		c.state = model.StateStopping
	} else if recovering && c.coreWarning == "" && c.failover.worker != nil && c.failover.worker.session != session {
		c.refreshFailoverLocked()
	}
	c.mu.Unlock()
	if !ds.Running {
		message := "Ядро VPN остановлено"
		if details := strings.TrimSpace(ds.LastError); details != "" {
			message += ": " + details
		}
		// Ending the session cancels its traffic poller and possibly this request.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = c.endSessionLocked(cleanup, errors.New(message))
	}
}

func (c *Controller) serviceStopFailed(err error) error {
	c.mu.Lock()
	if c.usingServiceCore {
		c.state = model.StateConnected
		c.coreWarning = unconfirmedCore
	} else {
		c.state = model.StateError
	}
	c.lastError = err.Error()
	c.mu.Unlock()
	c.localRunner.AppendLog("warn", "client", err.Error())
	return err
}

// opMu is held for the complete transition, including proxy rollback.
func (c *Controller) endSessionLocked(ctx context.Context, cause error) error {
	c.mu.Lock()
	c.sessionID++
	if c.streamCancel != nil {
		c.streamCancel()
		c.streamCancel = nil
	}
	c.resetExitIPLocked()
	c.startedAt = nil
	c.traffic = model.TrafficSample{}
	c.usingServiceCore = false
	c.protectionExpected = false
	c.stopFailoverLocked()
	c.coreWarning = ""
	c.proxyWarning = ""
	c.state = model.StateDisconnected
	c.lastError = ""
	if cause != nil {
		c.state = model.StateError
		c.lastError = cause.Error()
	}
	c.mu.Unlock()

	err := errors.Join(cause, c.restoreProxyLocked(ctx), c.clearCoreJournalLocked())
	if err != nil {
		c.failState(err)
	}
	return err
}

func (c *Controller) clearCoreJournalLocked() error {
	if c.corePID == 0 {
		return nil
	}
	j, err := c.journal.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pid := c.corePID
	c.corePID = 0
	if j == nil || j.SingBoxPID != pid {
		return nil
	}
	j.TunActive = false
	j.SingBoxPID = 0
	if !j.ProxyActive && !j.DPIActive {
		return c.journal.Clear()
	}
	return c.journal.Save(j)
}

func (c *Controller) configureProxyLocked(ctx context.Context, settings model.AppSettings, ovpn *configgen.OpenVPNRuntimeState, viaService bool) error {
	var err error
	if settings.Mode == model.ModeTUN || c.proxyPort != settings.MixedPort {
		err = c.restoreProxyLocked(ctx)
	}
	if err == nil && settings.Mode != model.ModeTUN {
		var bypass []string
		if settings.OpenVPN.Enabled && ovpn != nil && ovpn.AdapterUp && ovpn.InterfaceName != "" {
			for _, domains := range [][]string{ovpn.DNSSuffixes, settings.OpenVPN.CustomDomains} {
				for _, domain := range domains {
					if s := strings.TrimPrefix(strings.TrimSpace(domain), "."); s != "" {
						bypass = append(bypass, "*."+s, s)
					}
				}
			}
		}
		c.proxyPort = settings.MixedPort
		err = c.setProxy(ctx, c.proxyPort, bypass, viaService)
		if err != nil {
			err = fmt.Errorf("Не удалось включить системный прокси: %w", errors.Join(err, c.restoreProxyLocked(ctx)))
		}
	}
	warning := ""
	if err != nil {
		if settings.Mode == model.ModeSystemProxy {
			return err
		}
		warning = err.Error()
		c.localRunner.AppendLog("warn", "client", warning)
	}
	c.mu.Lock()
	c.proxyWarning = warning
	c.mu.Unlock()
	return nil
}

// The journal must still belong to this session. netguard additionally checks
// the live proxy so a user's intervening change is never reverted.
func (c *Controller) restoreProxyLocked(ctx context.Context) error {
	if c.proxyPort == 0 {
		return nil
	}
	j, err := c.journal.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if j != nil && j.ProxyActive && j.OurProxyAddress == fmt.Sprintf("127.0.0.1:%d", c.proxyPort) {
		if err := c.setProxy(ctx, 0, nil, false); err != nil {
			return err
		}
	}
	c.proxyPort = 0
	return nil
}

func (c *Controller) setSystemProxy(ctx context.Context, port uint16, bypass []string, viaService bool) error {
	if port != 0 {
		return netguard.EnableSystemProxy(c.journal, port, bypass)
	}
	_, err := netguard.DisableSystemProxy(c.journal, false)
	return err
}
