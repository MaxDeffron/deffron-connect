package sim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// Never echo the checker's stderr: errors may include addresses or credentials.
// The explicit empty path is reserved for model-only unit tests.
var (
	ErrCheckUnavailable = errors.New("sing-box check unavailable: verify the core path and permissions")
	ErrCheckTimeout     = errors.New("sing-box check timed out")
	ErrInvalidConfig    = errors.New("sing-box rejected the configuration")
)

func checkConfig(binary string, config []byte) error {
	path, err := filepath.Abs(binary)
	if err != nil {
		return ErrCheckUnavailable
	}
	dir, err := os.MkdirTemp("", "myvpn-check-*")
	if err != nil {
		return ErrCheckUnavailable
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err = runChecker(ctx, func() error {
		cmd := exec.CommandContext(ctx, path, "check", "-c", "stdin")
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(config)
		return cmd.Run()
	})
	if err != nil {
		if ctx.Err() != nil {
			return ErrCheckTimeout
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return ErrInvalidConfig
		}
		return ErrCheckUnavailable
	}
	return nil
}

// Windows can briefly lock the executable between consecutive checks. Retry
// only a failed launch, never a started process or a rejected configuration.
// The caller's original deadline covers every attempt and wait.
func runChecker(ctx context.Context, run func() error) error {
	const sharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION
	for delay := 100 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		err := run()
		var launch *os.PathError
		if runtime.GOOS != "windows" || !errors.As(err, &launch) || launch.Op != "fork/exec" || !errors.Is(launch.Err, sharingViolation) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}
