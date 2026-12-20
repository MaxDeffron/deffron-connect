package dpi

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"myvpn/internal/integrity"
)

func TestRejectUnsafeLaunchParameters(t *testing.T) {
	for _, id := range []string{`..\outside`, `C:\file`, "../foreign", "service", "nul", "a:b", "foo\nbar", "general."} {
		if err := ValidateLaunchSpec(LaunchSpec{PresetID: id}); err == nil {
			t.Errorf("unsafe preset accepted: %q", id)
		}
	}
	for _, spec := range []LaunchSpec{
		{GameFilter: "bad"}, {IPSetMode: "bad"}, {CustomDomains: []string{"valid\r\nextra"}},
		{ExcludeServerIPs: []string{"bad/23"}}, {ExcludeServerIPs: []string{"127.0.0.1/32\n::1"}},
	} {
		if ValidateLaunchSpec(spec) == nil {
			t.Fatal("unsafe launch spec accepted")
		}
	}
	if err := ValidateLaunchSpec(LaunchSpec{PresetID: "general (ALT13)", ExcludeServerIPs: []string{"192.0.2.1", "2001:db8::1", "2001:db8::/64"}}); err != nil {
		t.Fatal(err)
	}
	bin, lists := filepath.Join(t.TempDir(), "bin"), filepath.Join(t.TempDir(), "lists")
	for _, arg := range []string{`--debug=@file.log`, `--hostlist=C:\unexpected.txt`, `--ipset=..\unexpected.txt`, `--dpi-desync-fake-tls=C:\outside.bin`, `@file`} {
		if err := checkStrategyArgs([]string{arg}, bin, lists); err == nil {
			t.Errorf("unsafe kit argument accepted %q", arg)
		}
	}
}

func TestIdleDPIStopDoesNotTouchOtherRunner(t *testing.T) {
	other := NewRunner(t.TempDir(), t.TempDir())
	sentinel := &exec.Cmd{}
	other.cmd = sentinel
	idle := NewRunner(t.TempDir(), t.TempDir())
	if err := idle.Stop(); err != nil || other.cmd != sentinel || len(idle.RecentLogs()) != 0 {
		t.Fatal("idle stop changed process state")
	}
}

func TestRunnerChecksKitBeforeReplacingChild(t *testing.T) {
	r := NewRunner(filepath.Join(t.TempDir(), "zapret"), t.TempDir())
	sentinel := &exec.Cmd{}
	r.cmd = sentinel
	var f *integrity.Failure
	if _, err := r.Start(LaunchSpec{PresetID: "general"}); !errors.As(err, &f) || f.File != "zapret/bin/winws.exe" || r.cmd != sentinel {
		t.Fatalf("incomplete DPI kit: %v", err)
	}
	if _, err := r.Start(LaunchSpec{PresetID: "unlisted"}); err == nil || errors.As(err, &f) || r.cmd != sentinel {
		t.Fatalf("unlisted preset: %v", err)
	}
}
