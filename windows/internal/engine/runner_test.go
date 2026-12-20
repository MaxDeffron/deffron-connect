package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"myvpn/internal/integrity"
	"myvpn/internal/model"
)

// Run this test executable as a minimal CLI. No sing-box installation or
// privileges are needed, and no test invokes the run command.
func TestMain(m *testing.M) {
	if dir := os.Getenv("MYVPN_ENGINE_TEST_CLI"); dir != "" && len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			if err := os.WriteFile(filepath.Join(dir, "probe"), []byte("version"), 0o600); err != nil {
				os.Exit(2)
			}
			fmt.Print("sing-box version test\nextra metadata\n")
			os.Exit(0)
		case "check":
			input, err := io.ReadAll(os.Stdin)
			if err != nil || len(os.Args) < 4 || os.Args[2] != "-c" || os.Args[3] != "stdin" || string(input) != "{}" {
				fmt.Fprint(os.Stderr, "invalid input")
				os.Exit(1)
			}
			os.Exit(0)
		}
		os.Exit(2)
	}
	os.Exit(m.Run())
}

func testRunner(t *testing.T) *Runner {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("MYVPN_ENGINE_TEST_CLI", dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := NewRunner(exe, dir, nil)
	// TestMain provides the synthetic version/check CLI in this test process.
	r.hold = func(bool) (func(), error) { return func() {}, nil }
	return r
}

func TestConcurrentChecksDoNotShareAConfigFile(t *testing.T) {
	r := testRunner(t)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			input := "{}"
			if i%2 != 0 {
				input = "bad"
			}
			err := r.ValidateConfig([]byte(input))
			if input == "{}" && err != nil || input == "bad" && (err == nil || !strings.Contains(err.Error(), "invalid input")) {
				t.Errorf("check(%q): %v", input, err)
			}
		})
	}
	wg.Wait()
	entries, err := os.ReadDir(r.workDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unexpected files after validation: %v %v", entries, err)
	}
}

func TestCheckReportsMissingExecutable(t *testing.T) {
	dir := t.TempDir()
	r := NewRunner(filepath.Join(dir, "sing-box.exe"), dir, nil)
	if err := r.ValidateConfig([]byte("{}")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lost original launch failure: %v", err)
	}
}

func TestVersionPollDoesNotRelaunchCore(t *testing.T) {
	r := testRunner(t)
	const want = "sing-box version test"
	if got := r.SingBoxVersion(); got != want {
		t.Fatalf("initial probe: %q", got)
	}
	probe := filepath.Join(r.workDir, "probe")
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	if got := r.SingBoxVersion(); got != want {
		t.Fatalf("cached version: %q", got)
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Fatal("repeated status poll launched a subprocess")
	}
}

func TestOutputCanDrainWhileStopHoldsProcessLock(t *testing.T) {
	r := NewRunner("", "", nil)
	r.mu.Lock()
	defer r.mu.Unlock()
	done := make(chan struct{})
	go func() {
		r.captureStream(io.NopCloser(strings.NewReader("last log line\n")))
		close(done)
	}()
	select {
	case <-done:
		if logs := r.RecentLogs(); len(logs) != 1 || logs[0].Message != "last log line" {
			t.Fatalf("lost final output: %v", logs)
		}
	case <-time.After(time.Second):
		t.Fatal("pipe readers blocked on the process lock during stop")
	}
}

func TestProbeRetriesOnlyLockedLaunch(t *testing.T) {
	locked := &os.PathError{Op: "fork/exec", Err: syscall.Errno(32)}
	attempts := 0
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	out, err := runProbe(ctx, func() ([]byte, error) {
		attempts++
		if attempts == 1 {
			return nil, locked
		}
		return []byte("config rejected"), os.ErrInvalid
	})
	if attempts != 2 || err != os.ErrInvalid || string(out) != "config rejected" {
		t.Fatalf("attempts %d, got %q %v", attempts, out, err)
	}
	_, err = runProbe(ctx, func() ([]byte, error) { cancel(); return nil, locked })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestInvalidImageLeavesExistingSessionAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sing-box.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(path, dir, nil)
	if got := r.SingBoxVersion(); got != "не проверен" {
		t.Fatalf("reported %q", got)
	}
	var failure *integrity.Failure
	if err := r.ValidateConfig(nil); !errors.As(err, &failure) || failure.State != "changed" {
		t.Fatalf("config probe: %v", err)
	}
	for _, mode := range []model.TunnelMode{model.ModeTUN, model.ModeTUNAndProxy, model.ModeSystemProxy} {
		g := &syntheticGuard{active: true}
		s := model.DefaultSettings()
		s.Mode = mode
		if _, err := r.StartValidated(nil, s, g); !errors.As(err, &failure) || g.arms != 0 || g.releases != 0 || !g.active {
			t.Fatalf("mode=%v err=%v guard=%+v", mode, err, g)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "active-config.json")); !os.IsNotExist(err) {
		t.Fatal("wrote a config before verifying the image")
	}
}
