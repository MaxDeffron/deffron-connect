// Package testkit lets integration tests share one read-only, pinned runtime
// without copying executables or drivers into per-test directories.
package testkit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"myvpn/internal/integrity"
)

func Runtime(t *testing.T, group integrity.Group) string {
	t.Helper()
	bin := os.Getenv("DEFFRON_TEST_RUNTIME")
	if bin == "" {
		dir, err := filepath.Abs("../../bin")
		if err != nil {
			t.Fatal(err)
		}
		bin = dir
		marker := "sing-box.exe"
		if group == integrity.DPI {
			marker = "zapret"
		}
		if _, err := os.Lstat(filepath.Join(bin, marker)); errors.Is(err, os.ErrNotExist) {
			t.Skipf("optional integration test requires %s", marker)
		}
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("DEFFRON_TEST_RUNTIME must be an absolute bin directory")
	}
	closeKit, err := integrity.Hold(bin, group)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeKit)
	return bin
}
