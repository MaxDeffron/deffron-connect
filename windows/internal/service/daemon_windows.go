package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"myvpn/internal/dpi"
	"myvpn/internal/engine"
	"myvpn/internal/netguard"
)

// The daemon and children use the protected service installation. They never
// execute files or read recovery instructions from the portable UI directory.
type Daemon struct {
	owner      string
	runtimeDir string
	runner     *engine.Runner
	dpiRunner  *dpi.Runner
	opMu       sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	quitCh     chan struct{}
}

func newDaemon(root, owner string) *Daemon {
	runtimeDir := filepath.Join(root, "runtime")
	ctx, cancel := context.WithCancel(context.Background())
	return &Daemon{
		owner: owner, runtimeDir: runtimeDir, ctx: ctx, cancel: cancel,
		quitCh:    make(chan struct{}, 1),
		runner:    engine.NewRunner(filepath.Join(root, "bin", "sing-box.exe"), runtimeDir, nil),
		dpiRunner: dpi.NewRunner(filepath.Join(root, "bin", "zapret"), runtimeDir),
	}
}

func (d *Daemon) requestQuit() {
	select {
	case d.quitCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) serve(pipe *os.File) {
	defer pipe.Close()
	ctx, cancel := context.WithTimeout(d.ctx, 20*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { pipe.Close() })
	defer stop()
	var req request
	if err := readFrame(pipe, &req); err != nil {
		_ = writeFrame(pipe, response{Error: err.Error()})
		return
	}
	resp, err := d.dispatch(ctx, req)
	if err != nil {
		resp = response{Error: err.Error()}
	}
	_ = writeFrame(pipe, resp)
	if req.Command == "quit" && err == nil {
		d.requestQuit()
	}
}

func (d *Daemon) dispatch(ctx context.Context, req request) (response, error) {
	var result response
	if (req.Command == "start") != (req.Core != nil) ||
		(req.Command == "dpi/start") != (req.DPI != nil) ||
		(req.Command == "heal") != (req.DryRun != nil) {
		return result, errors.New("неверные параметры команды")
	}
	if req.Command == "status" {
		result.Status = d.status()
		return result, nil
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	var err error
	switch req.Command {
	case "start":
		cfg, buildErr := req.Core.build(d.runtimeDir)
		if buildErr != nil {
			return result, buildErr
		}
		result.PID, err = d.runner.Start(cfg)
	case "stop":
		err = d.runner.Stop()
	case "dpi/start":
		spec := *req.DPI
		if err := dpi.ValidateLaunchSpec(spec); err != nil {
			return result, err
		}
		// Detect the interface in the privileged runner.
		spec.PhysicalIfIdx, spec.AdaptedTS = 0, false
		result.PID, err = d.dpiRunner.Start(spec)
	case "dpi/stop":
		err = d.dpiRunner.Stop()
	case "heal":
		dry := *req.DryRun
		report := &netguard.HealReport{Triggered: true, DryRun: dry}
		if !dry {
			err = errors.Join(d.runner.Stop(), d.dpiRunner.Stop())
			report.Actions = []string{"Остановлены дочерние процессы службы"}
		} else {
			report.Actions = []string{"[Dry-Run] Остановка дочерних процессов службы"}
		}
		result.Heal = report
	case "quit":
		// Close the reply before signaling the service loop.
	default:
		return result, errors.New("неизвестная команда службы")
	}
	return result, err
}

func (d *Daemon) status() *DaemonStatusResponse {
	running, startedAt := d.runner.IsRunning()
	var startedUnix int64
	if startedAt != nil {
		startedUnix = startedAt.Unix()
	}
	return &DaemonStatusResponse{
		Running:        running,
		StartedAtUnix:  startedUnix,
		LastError:      d.runner.LastError(),
		SingBoxVersion: d.runner.SingBoxVersion(),
		DPI:            d.dpiRunner.Status(),
		RecentLogs:     append(d.runner.RecentLogs(), d.dpiRunner.RecentLogs()...),
	}
}

func (d *Daemon) shutdown() {
	d.cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.opMu.Lock()
		defer d.opMu.Unlock()
		_ = d.runner.Stop()
		_ = d.dpiRunner.Stop()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		// The process exiting closes both kill-on-close job handles.
	}
}

func (d *Daemon) Execute(_ []string, req <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	if err := d.listen(); err != nil {
		d.cancel()
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	defer d.shutdown()
	for {
		select {
		case <-d.quitCh:
			changes <- svc.Status{State: svc.StopPending}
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
				return false, 0
			}
		}
	}
}
