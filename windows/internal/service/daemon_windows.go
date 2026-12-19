package service

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"

	"myvpn/internal/dpi"
	"myvpn/internal/engine"
	"myvpn/internal/netguard"
)

// Daemon обслуживает локальный HTTP IPC от имени Windows Service и управляет sing-box.exe и модулем DPI (winws.exe).
type Daemon struct {
	rootDir    string
	dataDir    string
	singBoxExe string
	token      string
	runner     *engine.Runner
	dpiRunner  *dpi.Runner
	journal    *netguard.JournalStore
	httpServer *http.Server
	quitCh     chan struct{}
}

func NewDaemon(rootDir string) (*Daemon, error) {
	dataDir := filepath.Join(rootDir, "data")
	runtimeDir := filepath.Join(dataDir, "runtime")
	singBoxExe := filepath.Join(rootDir, "bin", "sing-box.exe")

	tok, err := EnsureIPCToken(dataDir)
	if err != nil {
		return nil, err
	}

	journal := netguard.NewJournalStore(dataDir)
	d := &Daemon{
		rootDir:    rootDir,
		dataDir:    dataDir,
		singBoxExe: singBoxExe,
		token:      tok,
		journal:    journal,
		quitCh:     make(chan struct{}, 1),
	}
	d.runner = engine.NewRunner(singBoxExe, runtimeDir, func(_ error) {
		// При остановке sing-box снимаем флаг TUN в журнале
		if j, err := journal.Load(); err == nil && j != nil {
			j.TunActive = false
			if !j.ProxyActive && !j.DPIActive {
				_ = journal.Clear()
			} else {
				_ = journal.Save(j)
			}
		}
	})
	d.dpiRunner = dpi.NewRunner(filepath.Join(rootDir, "bin", "zapret"), runtimeDir)
	return d, nil
}

func (d *Daemon) StartHTTP() error {
	// При старте службы проверяем, не осталось ли грязных хвостов после падения питания / BSOD (не стирая пользовательский ProxyActive)
	netguard.StartupSelfHealForService(d.journal, d.singBoxExe)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", d.withAuth(d.handleStatus))
	mux.HandleFunc("/v1/start", d.withAuth(d.handleStart))
	mux.HandleFunc("/v1/stop", d.withAuth(d.handleStop))
	mux.HandleFunc("/v1/dpi/start", d.withAuth(d.handleDPIStart))
	mux.HandleFunc("/v1/dpi/stop", d.withAuth(d.handleDPIStop))
	mux.HandleFunc("/v1/heal", d.withAuth(d.handleHeal))
	mux.HandleFunc("/v1/quit", d.withAuth(d.handleQuit))

	ln, err := net.Listen("tcp", ServiceListenAddr)
	if err != nil {
		return err
	}
	d.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = d.httpServer.Serve(ln)
	}()
	return nil
}

func (d *Daemon) Shutdown() {
	_ = d.runner.Stop()
	_ = d.dpiRunner.Stop()
	if d.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.httpServer.Shutdown(ctx)
	}
}

func (d *Daemon) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if d.token != "" && auth != d.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		next(w, r)
	}
}

func (d *Daemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	running, startedAt := d.runner.IsRunning()
	var startedUnix int64
	if startedAt != nil {
		startedUnix = startedAt.Unix()
	}
	logs := append(d.runner.RecentLogs(), d.dpiRunner.RecentLogs()...)
	_ = json.NewEncoder(w).Encode(DaemonStatusResponse{
		Running:        running,
		StartedAtUnix:  startedUnix,
		LastError:      d.runner.LastError(),
		SingBoxVersion: d.runner.SingBoxVersion(),
		DPI:            d.dpiRunner.Status(),
		RecentLogs:     logs,
	})
}

func (d *Daemon) handleStart(w http.ResponseWriter, r *http.Request) {
	var req StartCoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: false, Error: err.Error()})
		return
	}

	j, _ := d.journal.Load()
	if j == nil {
		j = &netguard.GuardJournal{}
	}
	j.TunActive = true
	j.SingBoxExePath = d.singBoxExe
	_ = d.journal.Save(j)

	pid, err := d.runner.Start(req.ConfigJSON)
	if err != nil {
		j.TunActive = false
		_ = d.journal.Save(j)
		_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: false, Error: err.Error()})
		return
	}
	j.SingBoxPID = pid
	_ = d.journal.Save(j)
	_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: true, PID: pid})
}

func (d *Daemon) handleStop(w http.ResponseWriter, _ *http.Request) {
	_ = d.runner.Stop()
	if j, err := d.journal.Load(); err == nil && j != nil {
		j.TunActive = false
		if !j.ProxyActive && !j.DPIActive {
			_ = d.journal.Clear()
		} else {
			_ = d.journal.Save(j)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (d *Daemon) handleDPIStart(w http.ResponseWriter, r *http.Request) {
	var req StartDPIRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: false, Error: err.Error()})
		return
	}
	j, _ := d.journal.Load()
	if j == nil {
		j = &netguard.GuardJournal{}
	}
	j.DPIActive = true
	j.WinwsExePath = filepath.Join(d.rootDir, "bin", "zapret", "bin", "winws.exe")
	_ = d.journal.Save(j)

	pid, err := d.dpiRunner.Start(req.Spec)
	if err != nil {
		j.DPIActive = false
		_ = d.journal.Save(j)
		_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: false, Error: err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: true, PID: pid})
}

func (d *Daemon) handleDPIStop(w http.ResponseWriter, _ *http.Request) {
	_ = d.dpiRunner.Stop()
	if j, err := d.journal.Load(); err == nil && j != nil {
		j.DPIActive = false
		if !j.ProxyActive && !j.TunActive {
			_ = d.journal.Clear()
		} else {
			_ = d.journal.Save(j)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (d *Daemon) handleHeal(w http.ResponseWriter, r *http.Request) {
	var req HealRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !req.DryRun {
		_ = d.runner.Stop()
		_ = d.dpiRunner.Stop()
	}
	rep := netguard.EmergencyReset(d.journal, d.singBoxExe, req.DryRun)
	_ = json.NewEncoder(w).Encode(rep)
}

func (d *Daemon) handleQuit(w http.ResponseWriter, _ *http.Request) {
	_ = d.runner.Stop()
	_ = d.dpiRunner.Stop()
	if j, err := d.journal.Load(); err == nil && j != nil {
		j.TunActive = false
		j.DPIActive = false
		if !j.ProxyActive {
			_ = d.journal.Clear()
		} else {
			_ = d.journal.Save(j)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	select {
	case d.quitCh <- struct{}{}:
	default:
	}
}

// Execute реализует интерфейс golang.org/x/sys/windows/svc.Handler для службы Windows.
func (d *Daemon) Execute(_ []string, req <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	if err := d.StartHTTP(); err != nil {
		changes <- svc.Status{State: svc.Stopped}
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case <-d.quitCh:
			changes <- svc.Status{State: svc.StopPending}
			d.Shutdown()
			return false, 0
		case c, ok := <-req:
			if !ok {
				return false, 0
			}
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				d.Shutdown()
				return false, 0
			}
		}
	}
}
