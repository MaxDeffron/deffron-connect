package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"myvpn/internal/integrity"
	"myvpn/internal/model"
)

const createNoWindowFlag = 0x08000000

// Runner управляет дочерним процессом официального бинарника sing-box.exe.
type Runner struct {
	mu         sync.Mutex
	binPath    string
	hold       func(bool) (func(), error)
	workDir    string
	cmd        *exec.Cmd
	doneCh     chan struct{}
	jobHandle  windows.Handle
	startedAt  *time.Time
	lastConfig []byte
	lastErr    string
	onExit     func(err error)

	// Stop waits for both output pipes while holding mu. Their readers must
	// be able to finish writing the last log lines independently.
	logMu       sync.Mutex
	logs        []model.LogEntry
	maxLogLines int

	versionMu   sync.Mutex
	version     string
	versionFile os.FileInfo
}

func NewRunner(binPath, workDir string, onExit func(err error)) *Runner {
	return &Runner{
		binPath: binPath,
		hold: func(tun bool) (func(), error) {
			if !filepath.IsAbs(binPath) || filepath.Clean(binPath) != binPath || !strings.EqualFold(filepath.Base(binPath), "sing-box.exe") {
				return nil, errors.New("Недопустимое имя ядра VPN")
			}
			if tun {
				return integrity.Hold(filepath.Dir(binPath), integrity.Core, integrity.Tunnel)
			}
			return integrity.Hold(filepath.Dir(binPath), integrity.Core)
		},
		workDir:     workDir,
		maxLogLines: 400,
		onExit:      onExit,
	}
}

// SingBoxVersion возвращает строку версии установленного sing-box.exe.
func (r *Runner) SingBoxVersion() string {
	r.versionMu.Lock()
	defer r.versionMu.Unlock()
	info, err := os.Stat(r.binPath)
	if err != nil {
		return "не найден"
	}
	if prev := r.versionFile; prev != nil && prev.Size() == info.Size() && prev.ModTime().Equal(info.ModTime()) && os.SameFile(prev, info) {
		return r.version
	}
	release, err := r.hold(false)
	if err != nil {
		var failure *integrity.Failure
		if errors.As(err, &failure) && failure.State == "changed" {
			r.versionFile, r.version = info, "не проверен"
		}
		return "не проверен"
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := runProbe(ctx, func() ([]byte, error) {
		cmd := exec.CommandContext(ctx, r.binPath, "version")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindowFlag, HideWindow: true}
		return cmd.Output()
	})
	if err != nil {
		return "не найден"
	}
	firstLine := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	r.versionFile = info
	r.version = strings.TrimSpace(firstLine)
	return r.version
}

// A short-lived Windows file lock can prevent creation of a checker
// process. Retry only that launch error, under the original deadline.
func runProbe(ctx context.Context, probe func() ([]byte, error)) ([]byte, error) {
	for delay := 100 * time.Millisecond; ; delay = min(delay*2, time.Second) {
		out, err := probe()
		var launch *os.PathError
		if !errors.As(err, &launch) || launch.Op != "fork/exec" || !errors.Is(launch.Err, windows.ERROR_SHARING_VIOLATION) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// ValidateConfig передаёт конфиг через stdin, без записи секретов во временный файл.
func (r *Runner) ValidateConfig(configBytes []byte) error {
	// На медленном диске первый запуск бинарника может занять несколько секунд.
	return r.validateConfig(configBytes, 15*time.Second)
}

func (r *Runner) validateConfig(configBytes []byte, timeout time.Duration) error {
	release, err := r.hold(false)
	if err != nil {
		return err
	}
	defer release()
	if err := os.MkdirAll(r.workDir, 0o755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := runProbe(ctx, func() ([]byte, error) {
		cmd := exec.CommandContext(ctx, r.binPath, "check", "-c", "stdin", "-D", r.workDir)
		cmd.Stdin = bytes.NewReader(configBytes)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindowFlag, HideWindow: true}
		return cmd.CombinedOutput()
	})
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("превышено время проверки конфига sing-box: %w", ctx.Err())
		}
		if len(bytes.TrimSpace(out)) == 0 {
			return fmt.Errorf("ошибка проверки конфига sing-box: %w", err)
		}
		return fmt.Errorf("ошибка проверки конфига sing-box: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// StartValidated replaces the core under the caller's operation lock.
// ValidateConfig must succeed on these bytes before the caller updates
// the session guard. A validation failure leaves both old resources intact.
func (r *Runner) StartValidated(configBytes []byte, settings model.AppSettings, guard SessionGuard) (int, error) {
	release, err := r.hold(settings.Mode == model.ModeTUN || settings.Mode == model.ModeTUNAndProxy)
	if err != nil {
		return 0, err
	}
	defer release()
	if guard != nil {
		return StartGuarded(guard, settings, r.binPath, func() (int, error) { return r.start(configBytes) })
	}
	if settings.ProtectTunnel() {
		return 0, errors.New("Защита Kill Switch недоступна")
	}
	return r.start(configBytes)
}

func (r *Runner) start(configBytes []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.stopLocked()

	cfgPath := filepath.Join(r.workDir, "active-config.json")
	if err := os.WriteFile(cfgPath, configBytes, 0o600); err != nil {
		return 0, err
	}

	cmd := exec.Command(r.binPath, "run", "-c", cfgPath, "-D", r.workDir)
	cmd.Dir = r.workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindowFlag, HideWindow: true}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}

	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("не удалось запустить sing-box.exe: %w", err)
	}

	// Привязываем дочерний процесс к Job Object с флагом KILL_ON_JOB_CLOSE:
	// если наш клиент или служба внезапно упадут, ядро Windows мгновенно закроет sing-box и его TUN/WFP!
	job, err := assignKillOnCloseJob(cmd.Process.Pid)
	if err != nil {
		// A child without a job could outlive this client or service.
		killErr := cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, errors.Join(fmt.Errorf("не удалось привязать sing-box к Job Object: %w", err), killErr)
	}
	r.jobHandle = job

	now := time.Now()
	doneCh := make(chan struct{})
	r.cmd = cmd
	r.doneCh = doneCh
	r.startedAt = &now
	r.lastConfig = append([]byte(nil), configBytes...)
	r.lastErr = ""
	r.AppendLog("info", "client", fmt.Sprintf("Ядро sing-box запущено (PID %d)", cmd.Process.Pid))

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() {
		defer pipeWG.Done()
		r.captureStream(stdout)
	}()
	go func() {
		defer pipeWG.Done()
		r.captureStream(stderr)
	}()
	go r.watchProcess(cmd, &pipeWG, doneCh)

	return cmd.Process.Pid, nil
}

// Stop аккуратно останавливает процесс sing-box.exe.
func (r *Runner) Stop() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	return nil
}

func (r *Runner) stopLocked() {
	doneCh := r.doneCh
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
	}
	if r.jobHandle != 0 {
		_ = windows.CloseHandle(r.jobHandle)
		r.jobHandle = 0
	}
	r.cmd = nil
	r.doneCh = nil
	r.startedAt = nil
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(2000 * time.Millisecond):
		}
	}
}

func (r *Runner) IsRunning() (bool, *time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cmd != nil && r.cmd.Process != nil, r.startedAt
}

func (r *Runner) LastConfig() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.lastConfig...)
}

func (r *Runner) AppendLog(level, source, msg string) {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	entry := model.LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Source:  source,
		Message: strings.TrimSpace(msg),
	}
	r.logs = append(r.logs, entry)
	if len(r.logs) > r.maxLogLines {
		r.logs = r.logs[len(r.logs)-r.maxLogLines:]
	}
}

func (r *Runner) RecentLogs() []model.LogEntry {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	out := make([]model.LogEntry, len(r.logs))
	copy(out, r.logs)
	return out
}

func (r *Runner) LastError() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

func (r *Runner) captureStream(rc io.ReadCloser) {
	scanner := bufio.NewScanner(rc)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lvl := "info"
		lower := strings.ToLower(line)
		if strings.Contains(lower, "error") || strings.Contains(lower, "fatal") {
			lvl = "error"
		} else if strings.Contains(lower, "warn") {
			lvl = "warn"
		}
		r.AppendLog(lvl, "core", line)
	}
}

func (r *Runner) watchProcess(cmd *exec.Cmd, pipeWG *sync.WaitGroup, doneCh chan struct{}) {
	if pipeWG != nil {
		pipeWG.Wait()
	}
	err := cmd.Wait()
	close(doneCh)

	var notify bool
	r.mu.Lock()
	if r.cmd == cmd {
		r.cmd = nil
		r.doneCh = nil
		r.startedAt = nil
		if r.jobHandle != 0 {
			_ = windows.CloseHandle(r.jobHandle)
			r.jobHandle = 0
		}
		if err != nil {
			r.lastErr = err.Error()
			r.AppendLog("error", "core", fmt.Sprintf("Процесс sing-box завершился: %v", err))
		}
		notify = true
	}
	r.mu.Unlock()

	if notify && r.onExit != nil {
		r.onExit(err)
	}
}

func assignKillOnCloseJob(pid int) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	defer windows.CloseHandle(proc)

	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}
