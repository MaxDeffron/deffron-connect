package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"myvpn/internal/integrity"
	"myvpn/internal/model"
)

func TestDPILaunchAndConcurrentEditSerialize(t *testing.T) {
	c := newTestController(t, t.TempDir())
	entered, release := make(chan struct{}), make(chan struct{})
	c.launchDPI = func(context.Context, model.AppSettings) error {
		close(entered)
		<-release
		return nil
	}
	started := make(chan error, 1)
	go func() { started <- c.StartDPI(t.Context()) }()
	<-entered
	handler := NewAPIMiddleware(c, nil)(nil)
	saved := make(chan int, 1)
	go func() {
		saved <- postSynthetic(handler, "/api/settings", `{"dpi":{"enabled":false,"enable_youtube":true},"mixed_port":21000}`).Code
	}()
	close(release)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if code := <-saved; code != 200 {
		t.Fatalf("settings rejected: %d", code)
	}
	s := c.store.GetSettings()
	if !s.DPI.Enabled || !s.DPI.EnableYouTube || !s.DPI.EnableDiscord || s.MixedPort != 21000 {
		t.Fatal("DPI launch or settings edit overwrote the other operation")
	}
}

func TestDPIAndRulesRestartCoreOnceAndReportFailure(t *testing.T) {
	for path, body := range map[string]string{
		"/api/settings":       `{"dpi":{"enable_youtube":true}}`,
		"/api/rules/override": `{"action":"add_item","group_id":"test","value":"test.invalid"}`,
	} {
		c := newTestController(t, t.TempDir())
		core := useSyntheticCore(c)
		core.startErr = errors.New("synthetic restart error")
		c.state = model.StateConnected
		c.usingServiceDPI = true
		c.store.data.Settings.DPI.Enabled = true
		reloads := 0
		c.launchDPI = func(context.Context, model.AppSettings) error {
			reloads++
			return nil
		}
		rec := postSynthetic(NewAPIMiddleware(c, nil)(nil), path, body)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), core.startErr.Error()) || core.starts != 1 || reloads != 1 {
			t.Fatalf("%s: HTTP %d, %d core starts, %d DPI launches", path, rec.Code, core.starts, reloads)
		}
	}
}

func TestMissingDPIDoesNotDisturbConnectedVPN(t *testing.T) {
	c := newTestController(t, t.TempDir())
	core := useSyntheticCore(c)
	c.state = model.StateConnected
	c.serviceGuard = true
	var f *integrity.Failure
	if err := c.StartDPI(t.Context()); !errors.As(err, &f) || f.Group != integrity.DPI || f.State != "missing" {
		t.Fatalf("wrong DPI failure: %v", err)
	}
	if core.starts != 0 || core.stops != 0 || !c.isConnected() || !c.serviceGuard || c.store.GetSettings().DPI.Enabled {
		t.Fatal("DPI failure changed the active session")
	}
}
