package service

import (
	"myvpn/internal/model"
	"strings"
	"testing"
)

func TestPersonalAndPortableInstallerIdentity(t *testing.T) {
	exe := `D:\Example Client\bin\myvpn-service.exe`
	for _, caller := range []string{exe, `D:\Example Client\myvpn.exe`, `D:\Example Client\DeffronConnect.exe`} {
		if !isInstallerCaller(exe, caller) {
			t.Fatal(caller)
		}
	}
	for _, caller := range []string{`D:\Other\myvpn.exe`, `D:\Other\DeffronConnect.exe`, `D:\Example Client\not-myvpn.exe`, `D:\Example Client\bin\myvpn.exe`} {
		if isInstallerCaller(exe, caller) {
			t.Fatal(caller)
		}
	}
}

type retainedGuard struct{ calls int }

func (g *retainedGuard) Active() bool                        { return true }
func (g *retainedGuard) Arm(model.AppSettings, string) error { g.calls++; return nil }
func (g *retainedGuard) Release() error                      { g.calls++; return nil }

func TestServiceGuardOnlyChangesAfterValidation(t *testing.T) {
	d := newDaemon(t.TempDir(), "synthetic")
	defer d.cancel()
	g := &retainedGuard{}
	d.guard = g
	s := model.DefaultSettings()
	s.KillSwitch = false
	s.ClashAPISecret = strings.Repeat("x", 24)
	r := &StartCoreRequest{Settings: s, Nodes: []model.Node{{Tag: "demo", Server: "192.0.2.10", Port: 443, Protocol: model.ProtoVLESS, UUID: "00000000-0000-4000-8000-000000000001"}}}
	if _, err := r.build(d.runtimeDir); err != nil {
		t.Fatal(err)
	}
	resp, err := d.dispatch(t.Context(), request{Command: "start", Core: r})
	if err == nil || resp.KillSwitchActive == nil || !*resp.KillSwitchActive || g.calls != 0 {
		t.Fatal("changed guard before validating with missing core", err)
	}
	r.Settings.KillSwitch = true
	r.Settings.RemoteDNS = "local"
	if _, err := r.build(d.runtimeDir); err == nil {
		t.Fatal("accepted unsupported bootstrap DNS")
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()
	if st, err := d.dispatch(t.Context(), request{Command: "status"}); err == nil || st.Status != nil {
		t.Fatal("transitional status exposed")
	}
}
