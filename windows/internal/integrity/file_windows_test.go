package integrity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBusyFileAndWriteProtectionDuringLaunch(t *testing.T) {
	bin, entries := fixture(t)
	path := filepath.Join(bin, "core")
	writer, err := os.OpenFile(path, os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hold(bin, entries, Core)
	writer.Close()
	var f *Failure
	if !errors.As(err, &f) || f.State != "locked" {
		t.Fatalf("writer: %v", err)
	}
	closeKit, err := hold(bin, entries, Core)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("x"), 0600); !locked(err) {
		t.Errorf("write during launch: %v", err)
	}
	if err = os.Remove(path); err == nil {
		t.Error("deletion during launch")
	}
	closeKit()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
}
