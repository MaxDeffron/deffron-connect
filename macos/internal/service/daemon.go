package service

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"myvpn/internal/engine"
	"myvpn/internal/netguard"
)

// Daemon обслуживает локальный HTTP IPC от имени macOS LaunchDaemon, управляет sing-box (utun)
// и автоматически восстанавливает соединения, маршруты и DNS после выхода MacBook из сна.
type Daemon struct {
	binDir     string
	dataDir    string
	singBoxBin string
	token      string
	runner     *engine.Runner
	journal    *netguard.JournalStore
	httpServer *http.Server
	sleepGuard *SleepWakeGuardian

	mu          sync.Mutex
	clashPort   uint16
	clashSecret string
}

func NewDaemon(binDir, dataDir string) (*Daemon, error) {
	// Отдельная рабочая папка runtime-daemon предотвращает конфликт прав root vs user (uid 501) на cache.db и active-config.json
	runtimeDir := filepath.Join(dataDir, "runtime-daemon")
	singBoxBin := filepath.Join(binDir, "sing-box")
	_ = os.MkdirAll(filepath.Join(dataDir, "runtime"), 0o755)
	netguard.SyncOwnerToUserDir(dataDir, dataDir)
	netguard.SyncOwnerToUserDir(filepath.Join(dataDir, "runtime"), dataDir)

	tok, err := EnsureIPCToken(dataDir)
	if err != nil {
		return nil, err
	}

	journal := netguard.NewJournalStore(dataDir)
	d := &Daemon{
		binDir:     binDir,
		dataDir:    dataDir,
		singBoxBin: singBoxBin,
		token:      tok,
		journal:    journal,
		clashPort:  29090,
	}
	d.runner = engine.NewRunner(singBoxBin, runtimeDir, func(_ error) {
		if j, err := journal.Load(); err == nil && j != nil {
			j.TunActive = false
			if !j.ProxyActive {
				_ = journal.Clear()
			} else {
				_ = journal.Save(j)
			}
		}
	})
	d.sleepGuard = NewSleepWakeGuardian(d)
	return d, nil
}

func (d *Daemon) StartHTTP() error {
	netguard.StartupSelfHeal(d.journal, d.singBoxBin)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", d.withAuth(d.handleStatus))
	mux.HandleFunc("/v1/start", d.withAuth(d.handleStart))
	mux.HandleFunc("/v1/stop", d.withAuth(d.handleStop))
	mux.HandleFunc("/v1/heal", d.withAuth(d.handleHeal))
	mux.HandleFunc("/v1/sysproxy", d.withAuth(d.handleSysProxy))
	mux.HandleFunc("/v1/quit", d.withAuth(d.handleQuit))

	ln, err := net.Listen("tcp", ServiceListenAddr)
	if err != nil {
		return err
	}
	d.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	d.sleepGuard.Start()
	go func() {
		_ = d.httpServer.Serve(ln)
	}()
	return nil
}

func (d *Daemon) Shutdown() {
	if d.sleepGuard != nil {
		d.sleepGuard.Stop()
	}
	_ = d.runner.Stop()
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
	_ = json.NewEncoder(w).Encode(DaemonStatusResponse{
		Running:        running,
		StartedAtUnix:  startedUnix,
		LastError:      d.runner.LastError(),
		SingBoxVersion: d.runner.SingBoxVersion(),
		RecentLogs:     d.runner.RecentLogs(),
	})
}

func (d *Daemon) handleStart(w http.ResponseWriter, r *http.Request) {
	var req StartCoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		_ = json.NewEncoder(w).Encode(StartCoreResponse{OK: false, Error: err.Error()})
		return
	}

	d.mu.Lock()
	if req.ClashAPIPort != 0 {
		d.clashPort = req.ClashAPIPort
	}
	d.clashSecret = req.ClashSecret
	d.mu.Unlock()

	j, _ := d.journal.Load()
	if j == nil {
		j = &netguard.GuardJournal{}
	}
	j.TunActive = true
	j.SingBoxExePath = d.singBoxBin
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
		if !j.ProxyActive {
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
	}
	rep := netguard.EmergencyReset(d.journal, d.singBoxBin, req.DryRun)
	_ = json.NewEncoder(w).Encode(rep)
}

func (d *Daemon) handleSysProxy(w http.ResponseWriter, r *http.Request) {
	var req SysProxyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		_ = json.NewEncoder(w).Encode(SysProxyResponse{OK: false, Error: err.Error()})
		return
	}
	if req.Enable {
		if err := netguard.EnableSystemProxy(d.journal, req.ListenPort, req.ExtraBypass); err != nil {
			_ = json.NewEncoder(w).Encode(SysProxyResponse{OK: false, Error: err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(SysProxyResponse{OK: true, Changed: true})
		return
	}
	changed, err := netguard.DisableSystemProxy(d.journal, req.ForceClear)
	if err != nil {
		_ = json.NewEncoder(w).Encode(SysProxyResponse{OK: false, Error: err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(SysProxyResponse{OK: true, Changed: changed})
}

func (d *Daemon) handleQuit(w http.ResponseWriter, _ *http.Request) {
	DisarmDaemonWakeFile(d.dataDir)
	_ = d.runner.Stop()
	if j, err := d.journal.Load(); err == nil && j != nil {
		j.TunActive = false
		if !j.ProxyActive {
			_ = d.journal.Clear()
		} else {
			_ = d.journal.Save(j)
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	go func() {
		time.Sleep(150 * time.Millisecond)
		d.Shutdown()
		os.Exit(0)
	}()
}
