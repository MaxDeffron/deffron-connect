package engine

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"myvpn/internal/model"
)

// Runner управляет дочерним процессом официального бинарника sing-box на macOS.
type Runner struct {
	mu         sync.Mutex
	binPath    string
	workDir    string
	cmd        *exec.Cmd
	doneCh     chan struct{}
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
		binPath:     binPath,
		workDir:     workDir,
		maxLogLines: 400,
		onExit:      onExit,
	}
}

func (r *Runner) BinPath() string {
	return r.binPath
}

// SingBoxVersion возвращает строку версии установленного sing-box.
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.binPath, "version")
	out, err := cmd.Output()
	if err != nil {
		return "не найден"
	}
	firstLine := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	r.versionFile = info
	r.version = strings.TrimSpace(firstLine)
	return r.version
}

// ValidateConfig передаёт конфиг через stdin, без записи секретов во временный файл.
func (r *Runner) ValidateConfig(configBytes []byte) error {
	// На медленном диске первый запуск бинарника может занять несколько секунд.
	return r.validateConfig(configBytes, 15*time.Second)
}

func (r *Runner) validateConfig(configBytes []byte, timeout time.Duration) error {
	if err := os.MkdirAll(r.workDir, 0o755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.binPath, "check", "-c", "stdin", "-D", r.workDir)
	cmd.Stdin = bytes.NewReader(configBytes)
	out, err := cmd.CombinedOutput()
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

// Start валидирует конфиг и запускает sing-box.
func (r *Runner) Start(configBytes []byte) (int, error) {
	// Оставляем время на перезапуск в пределах 8-секундного запроса к службе.
	if err := r.validateConfig(configBytes, 5*time.Second); err != nil {
		return 0, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.stopLocked()

	cfgPath := filepath.Join(r.workDir, "active-config.json")
	if err := os.WriteFile(cfgPath, configBytes, 0o600); err != nil {
		return 0, err
	}

	cmd := exec.Command(r.binPath, "run", "-c", cfgPath, "-D", r.workDir)
	cmd.Dir = r.workDir

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}

	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("не удалось запустить sing-box: %w", err)
	}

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

// Stop аккуратно останавливает процесс sing-box (на macOS сначала отправляет Interrupt для чистого снятия utun и маршрутов).
func (r *Runner) Stop() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	return nil
}

func (r *Runner) stopLocked() {
	doneCh := r.doneCh
	if r.cmd != nil && r.cmd.Process != nil {
		if runtime.GOOS != "windows" {
			_ = r.cmd.Process.Signal(os.Interrupt)
			if doneCh != nil {
				select {
				case <-doneCh:
				case <-time.After(1500 * time.Millisecond):
					_ = r.cmd.Process.Kill()
				}
			} else {
				_ = r.cmd.Process.Kill()
			}
		} else {
			_ = r.cmd.Process.Kill()
		}
	}
	r.cmd = nil
	r.doneCh = nil
	r.startedAt = nil
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(1500 * time.Millisecond):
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
