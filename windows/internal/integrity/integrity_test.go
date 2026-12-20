package integrity

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) (string, map[Group][]entry) {
	t.Helper()
	bin := t.TempDir()
	data := []byte("known bytes")
	if err := os.WriteFile(filepath.Join(bin, "core"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return bin, map[Group][]entry{
		Core:    {{"core", fmt.Sprintf("%x", sha256.Sum256(data))}},
		Tunnel:  {{"absent", strings.Repeat("0", 64)}},
		Service: {{"core", ""}},
	}
}

func TestHoldRejectsMissingChangedAndUnpinnedFiles(t *testing.T) {
	bin, entries := fixture(t)
	release, err := hold(bin, entries, Core)
	if err != nil {
		t.Fatal(err)
	}
	release()
	for _, tc := range []struct {
		groups []Group
		state  string
	}{
		{[]Group{Core, Tunnel}, "missing"}, {[]Group{Service}, "unverified"}, {[]Group{DPI}, "unverified"},
	} {
		_, err := hold(bin, entries, tc.groups...)
		var f *Failure
		if !errors.As(err, &f) || f.State != tc.state || strings.Contains(err.Error(), bin) {
			t.Fatalf("failure: %v", err)
		}
	}
	// Identical size and an untrusted sibling digest must not authorize changed bytes.
	if err := os.WriteFile(filepath.Join(bin, "core"), []byte("other bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "runtime.sha256"), []byte(fmt.Sprintf("%x  core", sha256.Sum256([]byte("other bytes")))), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = hold(bin, entries, Core)
	var f *Failure
	if !errors.As(err, &f) || f.State != "changed" {
		t.Fatalf("changed file: %v", err)
	}
}

func TestScanIsIndependentAndRedacted(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "wintun.dll"), []byte("private fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	checks := Scan(bin)
	if len(checks) != 4 || checks[0].State != "missing" || checks[1].State != "changed" || checks[2].State != "missing" || checks[3].State != "optional" {
		t.Fatal(checks)
	}
	if err := os.Mkdir(filepath.Join(bin, "zapret"), 0700); err != nil {
		t.Fatal(err)
	}
	checks = Scan(bin)
	b, _ := json.Marshal(checks)
	if checks[3].State != "missing" || strings.Contains(string(b), filepath.Base(bin)) || strings.Contains(string(b), "private fixture") {
		t.Fatalf("report: %s", b)
	}
}

func TestRejectLinkedFilesAndDirectories(t *testing.T) {
	bin, entries := fixture(t)
	if err := os.Symlink(filepath.Join(bin, "core"), filepath.Join(bin, "link")); err != nil {
		t.Skip("symlinks unavailable on this host")
	}
	if err := os.Symlink(bin, filepath.Join(bin, "dir")); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"link", "dir/core"} {
		_, state, _ := verify(bin, entry{file, entries[Core][0].digest})
		if state != "unsafe" {
			t.Errorf("%s: %s", file, state)
		}
	}
}

func TestCatalogOnlyCoversShippedFiles(t *testing.T) {
	if len(Files(Core)) != 1 || len(Files(Tunnel)) != 1 || len(Files(Service)) != 1 || len(Files(DPI)) != 44 {
		t.Fatal("review shipped files when updating runtime pins")
	}
	for _, file := range Files(DPI) {
		if !strings.HasPrefix(file, "zapret/") || strings.Contains(file, "-user.") {
			t.Fatal(file)
		}
	}
}

func TestRuntimeKitIfSupplied(t *testing.T) {
	bin := os.Getenv("DEFFRON_TEST_RUNTIME")
	if bin == "" {
		t.Skip("set DEFFRON_TEST_RUNTIME for a read-only check of a complete runtime")
	}
	closeKit, err := Hold(bin, Core, Tunnel, DPI)
	if err != nil {
		t.Fatal(err)
	}
	closeKit()
}
