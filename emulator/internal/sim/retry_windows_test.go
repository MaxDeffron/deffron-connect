package sim

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestCheckerSharingViolation(t *testing.T) {
	locked := &os.PathError{Op: "fork/exec", Err: syscall.Errno(32)}
	tries := 0
	err := runChecker(t.Context(), func() error {
		tries++
		if tries == 1 {
			return locked
		}
		return nil
	})
	if err != nil || tries != 2 {
		t.Fatalf("retry: %v, attempts %d", err, tries)
	}
	for _, failure := range []error{ErrInvalidConfig, os.ErrPermission, os.ErrNotExist, &os.PathError{Op: "write", Err: syscall.Errno(32)}} {
		tries = 0
		got := runChecker(t.Context(), func() error { tries++; return failure })
		if got != failure || tries != 1 {
			t.Fatalf("unexpected retry: %v (%d)", got, tries)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = runChecker(ctx, func() error { cancel(); return locked })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
