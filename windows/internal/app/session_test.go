package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myvpn/internal/engine"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
	"myvpn/internal/service"
)

// No sing-box, service, adapter or proxy is used by these tests.
type syntheticCore struct {
	coreRunner
	starts, stops int
	startErr      error
}

func (r *syntheticCore) ValidateConfig([]byte) error { return nil }

func (r *syntheticCore) StartValidated([]byte, model.AppSettings, engine.SessionGuard) (int, error) {
	r.starts++
	return 123, r.startErr
}

func (r *syntheticCore) Stop() error {
	r.stops++
	return nil
}

func useSyntheticCore(c *Controller) *syntheticCore {
	core := &syntheticCore{coreRunner: c.localRunner}
	c.localRunner = core
	c.store.data.Settings.Mode = model.ModeSystemProxy
	c.store.data.Profiles = []model.Profile{{ID: "test", Nodes: []model.Node{{
		Tag: "test", Server: "192.0.2.10", Port: 443, Protocol: model.ProtoVLESS,
		UUID: "00000000-0000-4000-8000-000000000001",
	}}}}
	return core
}

func TestServiceCheckTimeoutAndLateReply(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state, c.usingServiceCore = model.StateConnected, true
	c.streamCancel = func() { t.Fatal("stale status canceled the active session") }
	c.cachedExitIP = ExternalIPInfo{IP: "192.0.2.100", ViaVPN: true}
	c.pollService(t.Context(), false, func(ctx context.Context) (*service.DaemonStatusResponse, error) {
		if _, ok := ctx.Deadline(); !ok || !c.opMu.TryLock() {
			t.Fatal("unbounded or serialized daemon request")
		}
		c.opMu.Unlock()
		return nil, context.DeadlineExceeded
	})
	if !c.isConnected() || !c.usingServiceCore || c.coreWarning == "" || c.cachedExitIP.IP != "" {
		t.Fatal("timeout must mark the session unconfirmed and invalidate the IP, preserving disconnect")
	}
	now := time.Now()
	c.observeService(t.Context(), c.sessionID, now, &service.DaemonStatusResponse{Running: true}, nil)
	c.observeService(t.Context(), c.sessionID, now.Add(-time.Second), &service.DaemonStatusResponse{}, nil)
	if !c.isConnected() || c.coreWarning != "" {
		t.Fatal("older status overrode a successful health check")
	}
	c.pollService(t.Context(), false, func(ctx context.Context) (*service.DaemonStatusResponse, error) {
		c.mu.Lock()
		c.sessionID++ // A replacement core finished starting during the poll.
		c.mu.Unlock()
		return &service.DaemonStatusResponse{LastError: "previous session"}, nil
	})
	if !c.isConnected() || c.lastError != "" {
		t.Fatal("a late failure ended the replacement session")
	}
}

func TestServiceExitRestoresOnlyOwnedProxy(t *testing.T) {
	for _, address := range []string{"127.0.0.1:20808", "127.0.0.1:3128"} {
		c := newTestController(t, t.TempDir())
		start := time.Now()
		c.startedAt, c.state, c.usingServiceCore = &start, model.StateConnected, true
		c.traffic.UpTotal = 100
		c.proxyPort = 20808
		c.cachedExitIP = ExternalIPInfo{IP: "192.0.2.50", ViaVPN: true}
		canceled, restored := false, false
		c.streamCancel = func() { canceled = true }
		if err := c.journal.Save(&netguard.GuardJournal{ProxyActive: true, OurProxyAddress: address}); err != nil {
			t.Fatal(err)
		}
		c.setProxy = func(_ context.Context, port uint16, _ []string, _ bool) error {
			if port != 0 || restored {
				t.Fatal("unexpected proxy change")
			}
			restored = true
			return c.journal.Clear()
		}
		c.pollService(t.Context(), false, func(context.Context) (*service.DaemonStatusResponse, error) {
			return &service.DaemonStatusResponse{LastError: "child stopped"}, nil
		})
		if !canceled || c.streamCancel != nil || c.usingServiceCore || c.startedAt != nil || c.traffic.UpTotal != 0 || c.cachedExitIP.IP != "" ||
			c.state != model.StateError || !strings.Contains(c.lastError, "child stopped") || restored != (address == "127.0.0.1:20808") {
			t.Fatalf("incorrect cleanup for address %s, restored=%t state=%s", address, restored, c.state)
		}
	}
}

func TestProxyOnlyFailureStopsCoreAndCombinedModeWarns(t *testing.T) {
	c := newTestController(t, t.TempDir())
	core := useSyntheticCore(c)
	failure := errors.New("proxy write rejected")
	c.setProxy = func(context.Context, uint16, []string, bool) error { return failure }
	if err := c.Connect(t.Context()); !errors.Is(err, failure) || core.starts != 1 || core.stops != 1 || c.state != model.StateError || c.startedAt != nil {
		t.Fatalf("proxy-only failure: err=%v, starts=%d, stops=%d, state=%s", err, core.starts, core.stops, c.state)
	}
	if _, err := c.journal.Load(); !os.IsNotExist(err) {
		t.Fatalf("stale core journal: %v", err)
	}
	settings := c.store.GetSettings()
	settings.Mode = model.ModeTUNAndProxy
	if err := c.configureProxyLocked(t.Context(), settings, nil, true); err != nil || !strings.Contains(c.proxyWarning, failure.Error()) {
		t.Fatalf("combined mode: err=%v, warning=%q", err, c.proxyWarning)
	}
	settings.Mode = model.ModeTUN
	if err := c.configureProxyLocked(t.Context(), settings, nil, true); err != nil || c.proxyWarning != "" {
		t.Fatal("stale proxy warning after switching to TUN")
	}
}

func TestRepeatedSelectionPreservesLiveSession(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.store.data.ActiveProfileID = "same"
	c.store.path = filepath.Join(c.dataDir, "missing", "must-not-write.json")
	c.cachedExitIP = ExternalIPInfo{IP: "192.0.2.1"}
	for _, id := range []string{"same", ""} {
		if err := c.SelectNode(t.Context(), id, "auto"); err != nil || c.cachedExitIP.IP == "" {
			t.Fatalf("reselecting the active server changed the session: %v", err)
		}
	}
}

func TestShutdownDeadlineWhileOperationIsBusy(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.store.data.Settings.DryRunMode = true
	c.opMu.Lock()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	returned := make(chan struct{})
	go func() { c.ShutdownApp(ctx); close(returned) }()
	select {
	case <-returned:
		c.opMu.Unlock()
	case <-time.After(time.Second):
		c.opMu.Unlock()
		t.Fatal("shutdown waited past its deadline")
	}
	c.ShutdownApp(t.Context())
	if !c.shuttingDown {
		t.Fatal("shutdown did not block future reconnects")
	}
}

func postSynthetic(handler http.Handler, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec
}

func TestSettingsPatchesAndRuleUpdatesPreserveEachOther(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.store.data.Settings.DryRunMode = true
	c.store.data.Settings.OpenVPN.AdapterName = "synthetic"
	handler := NewAPIMiddleware(c, nil)(nil)
	patches := []string{`{"launch_on_startup":true}`, `{"openvpn":{"gateway_host":"test.invalid"}}`, `{"mixed_port":21555}`}
	results := make(chan *httptest.ResponseRecorder, len(patches)+5)
	for _, patch := range patches {
		go func() { results <- postSynthetic(handler, "/api/settings", patch) }()
	}
	for i := range 5 {
		go func() {
			results <- postSynthetic(handler, "/api/rules/override", fmt.Sprintf(`{"action":"add_item","group_id":"test","value":"%d.invalid"}`, i))
		}()
	}
	for range cap(results) {
		rec := <-results
		if rec.Code != 200 {
			t.Fatalf("update failed: %d %s", rec.Code, rec.Body)
		}
	}
	reloaded, err := NewStore(c.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := reloaded.GetSettings()
	if !s.DryRunMode || !s.LaunchOnStartup || s.OpenVPN.AdapterName != "synthetic" || s.OpenVPN.GatewayHost != "test.invalid" || len(s.RuleOverrides.AddedItems["test"]) != 5 || s.MixedPort != 21555 {
		t.Fatal("concurrent changes were lost")
	}
}

func TestSettingsRejectInvalidPortsAndMigrateMissingPorts(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.store.data.Settings.DryRunMode = true
	handler := NewAPIMiddleware(c, nil)(nil)
	for _, patch := range []string{`{"mixed_port":0}`, `{"mixed_port":29090}`, `{"clash_api_port":20808}`, `{"mixed_port":null}`, `{"mixed_port":1023}`, `{"clash_api_port":65536}`, `{"clash_api_port":1234.5}`} {
		if rec := postSynthetic(handler, "/api/settings", patch); rec.Code != http.StatusBadRequest {
			t.Fatalf("accepted %s: %d", patch, rec.Code)
		}
	}
	if err := os.WriteFile(c.store.path, []byte(`{"settings":{"mode":"tun","device_hwid":"test","clash_api_secret":"test-secret"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	migrated, err := NewStore(c.dataDir)
	if err != nil || !validPorts(migrated.GetSettings()) {
		t.Fatalf("missing ports were not migrated: %v", err)
	}
}

func TestSettingsPreservePerAppPresetAcrossModes(t *testing.T) {
	for _, mode := range []model.PerAppMode{model.PerAppGlobal, model.PerAppWhitelist, model.PerAppBlacklist} {
		t.Run(string(mode), func(t *testing.T) {
			c := newTestController(t, t.TempDir())
			c.store.data.Settings.DryRunMode = true
			original := []model.AppTargetRule{{ID: "one", Enabled: true}, {ID: "two", Enabled: false}}
			presetMode := mode
			if mode == model.PerAppGlobal {
				presetMode = model.PerAppWhitelist
			}
			c.store.data.Settings.PerApp = model.PerAppSettings{
				Mode: mode, Targets: original, ActivePresetID: "saved",
				Presets: []model.PerAppPreset{{ID: "saved", Name: "Saved", Mode: presetMode, Targets: original}},
			}
			handler := NewAPIMiddleware(c, nil)(nil)
			rec := postSynthetic(handler, "/api/settings", `{"per_app":{"targets":[{"id":"one","enabled":true},{"id":"two","enabled":false},{"id":"new","enabled":true}]}}`)
			if rec.Code != 200 {
				t.Fatal(rec.Body.String())
			}
			check := func(wantCount int) {
				t.Helper()
				reloaded, err := NewStore(c.dataDir)
				if err != nil {
					t.Fatal(err)
				}
				got := reloaded.GetSettings().PerApp.Presets[0]
				if got.Mode != presetMode || len(got.Targets) != wantCount || got.Targets[0].ID != "one" || got.Targets[1].ID != "two" || got.Targets[1].Enabled {
					t.Fatalf("unexpected preset after save and reload: %+v", got)
				}
			}
			wantCount := 3
			if mode == model.PerAppGlobal {
				wantCount = 2
			}
			check(wantCount)
			if mode == model.PerAppWhitelist {
				// Legacy clients used to send this stale active preset when
				// moving one app to a new exclusion list from the DPI tab.
				rec = postSynthetic(handler, "/api/settings", `{"per_app":{"mode":"blacklist","active_preset_id":"saved","targets":[{"id":"other"}]}}`)
				if rec.Code != 200 || c.store.GetSettings().PerApp.ActivePresetID != "" {
					t.Fatal("incompatible preset was kept active")
				}
				check(wantCount)
			}
		})
	}
}

func TestServiceConfirmedStoppedBySCM(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.usingServiceCore, c.state = true, model.StateConnected
	c.pollService(t.Context(), false, func(context.Context) (*service.DaemonStatusResponse, error) {
		return nil, service.ErrServiceStopped
	})
	if c.state != model.StateError || c.usingServiceCore || c.coreWarning != "" {
		t.Fatal("confirmed service stop treated as a transient IPC error")
	}
}

func TestServiceUpgradeDoesNotInterruptActiveSession(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state, c.usingServiceCore = model.StateConnected, true
	if err := c.InstallService(); err == nil || !strings.Contains(err.Error(), "отключите VPN") || !c.isConnected() {
		t.Fatalf("active upgrade returned %v in state %s", err, c.state)
	}
	c.usingServiceCore = false
	c.usedService = true
	if err := c.Disconnect(t.Context()); err != nil || !c.usedService {
		t.Fatalf("disconnect forgot the helper this app started: %v", err)
	}
}
