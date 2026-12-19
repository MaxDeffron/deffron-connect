package dpi

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"myvpn/internal/model"
)

const createNoWindowFlag = 0x08000000

// Runner управляет процессом winws.exe внутри Windows Job Object и чисто выгружает драйвер WinDivert при остановке.
type Runner struct {
	mu          sync.Mutex
	zapretRoot  string
	runtimeDir  string
	cmd         *exec.Cmd
	doneCh      chan struct{}
	jobHandle   windows.Handle
	activeSpec  LaunchSpec
	lastErr     string
	logs        []model.LogEntry
	maxLogLines int
}

func NewRunner(zapretRoot, runtimeDir string) *Runner {
	return &Runner{
		zapretRoot:  zapretRoot,
		runtimeDir:  runtimeDir,
		maxLogLines: 200,
	}
}

func (r *Runner) IsAvailable() bool {
	presets, err := ListPresets(r.zapretRoot)
	return err == nil && len(presets) > 0
}

// Start запускает (или горячо перезапускает с новой стратегией) winws.exe без консольных окон.
func (r *Runner) Start(spec LaunchSpec) (int, error) {
	if spec.PhysicalIfIdx <= 0 {
		spec.PhysicalIfIdx = DetectPhysicalInterfaceIndex()
	}
	exePath, args, err := PrepareCommand(r.zapretRoot, r.runtimeDir, spec)
	if err != nil {
		r.setError(err.Error())
		return 0, err
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--dpi-desync-fooling=") && strings.Contains(a, "badseq") && !IsOSTCPTimestampsEnabled() {
			spec.AdaptedTS = true
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.stopLocked()

	cmd := exec.Command(exePath, args...)
	cmd.Dir = r.runtimeDir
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
		msg := fmt.Sprintf("не удалось запустить winws.exe: %v", err)
		r.lastErr = msg
		r.appendLogLocked("error", "dpi", msg)
		return 0, fmt.Errorf("%s", msg)
	}

	if job, jErr := assignKillOnCloseJob(cmd.Process.Pid); jErr == nil {
		r.jobHandle = job
	}

	doneCh := make(chan struct{})
	r.cmd = cmd
	r.doneCh = doneCh
	r.activeSpec = spec
	r.lastErr = ""
	r.appendLogLocked("info", "dpi", fmt.Sprintf(
		"Модуль DPI запущен: стратегия «%s» (PID %d, физ. адаптер ifIdx=%d, Игры=%v, Discord=%v, YouTube=%v)",
		spec.PresetID, cmd.Process.Pid, spec.PhysicalIfIdx, spec.EnableGames, spec.EnableDiscord, spec.EnableYouTube,
	))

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

// Stop останавливает winws.exe и полностью выгружает ядерный драйвер WinDivert (безопасно для античитов).
func (r *Runner) Stop() error {
	r.mu.Lock()
	wasRunning := r.cmd != nil
	r.stopLocked()
	if wasRunning {
		r.appendLogLocked("info", "dpi", "Модуль DPI остановлен, драйвер WinDivert выгружен")
	}
	r.mu.Unlock()

	CleanupWinDivert()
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
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(2000 * time.Millisecond):
		}
	}
}

func (r *Runner) Status() model.DPILiveInfo {
	avail := r.IsAvailable()
	r.mu.Lock()
	defer r.mu.Unlock()
	running := r.cmd != nil && r.cmd.Process != nil
	st := model.DPILiveInfo{
		Available: avail,
		Running:   running,
		LastError: r.lastErr,
	}
	if running {
		st.ActivePreset = r.activeSpec.PresetID
		st.GameFilter = r.activeSpec.GameFilter
		st.IPSetMode = r.activeSpec.IPSetMode
		st.PhysicalIfIdx = r.activeSpec.PhysicalIfIdx
		st.AdaptedTS = r.activeSpec.AdaptedTS
	}
	return st
}

func (r *Runner) RecentLogs() []model.LogEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.LogEntry, len(r.logs))
	copy(out, r.logs)
	return out
}

func (r *Runner) setError(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastErr = msg
	r.appendLogLocked("error", "dpi", msg)
}

func (r *Runner) appendLogLocked(level, source, msg string) {
	r.logs = append(r.logs, model.LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Source:  source,
		Message: strings.TrimSpace(msg),
	})
	if len(r.logs) > r.maxLogLines {
		r.logs = r.logs[len(r.logs)-r.maxLogLines:]
	}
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
		if strings.Contains(lower, "error") || strings.Contains(lower, "fail") || strings.Contains(lower, "cannot") {
			lvl = "error"
		}
		r.mu.Lock()
		if lvl == "error" {
			r.lastErr = line
		}
		r.appendLogLocked(lvl, "dpi", line)
		r.mu.Unlock()
	}
}

func (r *Runner) watchProcess(cmd *exec.Cmd, pipeWG *sync.WaitGroup, doneCh chan struct{}) {
	if pipeWG != nil {
		pipeWG.Wait()
	}
	err := cmd.Wait()
	close(doneCh)

	r.mu.Lock()
	if r.cmd == cmd {
		r.cmd = nil
		r.doneCh = nil
		if r.jobHandle != 0 {
			_ = windows.CloseHandle(r.jobHandle)
			r.jobHandle = 0
		}
		if err != nil {
			r.lastErr = fmt.Sprintf("winws.exe завершился: %v", err)
			r.appendLogLocked("error", "dpi", r.lastErr)
		}
	}
	r.mu.Unlock()
}

// CleanupWinDivert гарантированно завершает зависший winws.exe и выгружает драйвер WinDivert / WinDivert14 из ядра Windows.
func CleanupWinDivert() []string {
	var actions []string
	runSilent := func(name string, args ...string) error {
		c := exec.Command(name, args...)
		c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindowFlag, HideWindow: true}
		return c.Run()
	}

	if runSilent("taskkill.exe", "/F", "/IM", "winws.exe") == nil {
		actions = append(actions, "завершён процесс winws.exe")
	}
	for _, drv := range []string{"WinDivert", "WinDivert14"} {
		if runSilent("sc.exe", "query", drv) == nil {
			_ = runSilent("sc.exe", "stop", drv)
			_ = runSilent("sc.exe", "delete", drv)
			actions = append(actions, "выгружен ядерный драйвер "+drv)
		}
	}
	return actions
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
