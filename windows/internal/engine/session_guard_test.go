package engine

import (
	"errors"
	"testing"

	"myvpn/internal/model"
)

type syntheticGuard struct {
	active             bool
	arms, releases     int
	armErr, releaseErr error
}

func (g *syntheticGuard) Arm(s model.AppSettings, path string) error {
	g.arms++
	if g.armErr != nil {
		return g.armErr
	}
	if !s.ProtectTunnel() || path != "trusted" {
		return errors.New("unexpected guard policy")
	}
	g.active = true
	return nil
}
func (g *syntheticGuard) Release() error {
	g.releases++
	if g.releaseErr != nil {
		return g.releaseErr
	}
	g.active = false
	return nil
}
func (g *syntheticGuard) Active() bool { return g.active }

func TestGuardPrecedesEveryCoreReplacement(t *testing.T) {
	s := model.DefaultSettings()
	g := &syntheticGuard{}
	var startErr error
	launch := func() (int, error) {
		if !g.Active() || g.releases != 0 {
			t.Fatal("unguarded core replacement")
		}
		return 1, startErr
	}
	if _, err := StartGuarded(g, s, "trusted", launch); err != nil {
		t.Fatal(err)
	}
	s.Mode = model.ModeTUNAndProxy
	startErr = errors.New("simulated failure")
	if _, err := StartGuarded(g, s, "trusted", launch); !errors.Is(err, startErr) || !g.Active() {
		t.Fatal("lost protection on error")
	}
	g.armErr = errors.New("policy failed")
	if _, err := StartGuarded(g, s, "trusted", func() (int, error) { t.Fatal("started despite failed guard"); return 0, nil }); !errors.Is(err, g.armErr) || !g.Active() {
		t.Fatal(err)
	}
	g.releaseErr = errors.New("close error")
	if err := ReleaseGuard(g); !errors.Is(err, g.releaseErr) {
		t.Fatal(err)
	}
	g.releaseErr = nil
	if err := ReleaseGuard(g); err != nil || g.Active() {
		t.Fatal(err)
	}
}
func TestGuardSkipsOtherModesAndStopsOnOptOut(t *testing.T) {
	for _, configure := range []func(*model.AppSettings){
		func(s *model.AppSettings) { s.Mode = model.ModeSystemProxy },
		func(s *model.AppSettings) { s.KillSwitch = false },
		func(s *model.AppSettings) { s.DryRunMode = true },
	} {
		s := model.DefaultSettings()
		configure(&s)
		g := &syntheticGuard{}
		if s.ProtectTunnel() {
			t.Fatal("incorrect scope")
		}
		if s.DryRunMode {
			continue
		}
		g.active = true
		if _, err := StartGuarded(g, s, "trusted", func() (int, error) { return 1, nil }); err != nil || g.arms != 0 || g.releases != 1 || g.Active() {
			t.Fatal(err)
		}
	}
}
