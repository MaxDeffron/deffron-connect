package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
	"myvpn/internal/service"
)

func TestProtectionMigrationAndExplicitOptOut(t *testing.T) {
	c := newTestController(t, t.TempDir())
	useSyntheticCore(c)
	d := &c.store.data
	d.ActiveProfileID = "test"
	d.Settings.Mode = model.ModeTUN
	d.Settings.TunName = "myvpn-tun"
	settingsBytes, err := json.Marshal(d.Settings)
	if err != nil {
		t.Fatal(err)
	}
	var old map[string]any
	if err := json.Unmarshal(settingsBytes, &old); err != nil {
		t.Fatal(err)
	}
	delete(old, "kill_switch")
	delete(old, "failover")
	data, err := json.Marshal(map[string]any{"settings": old, "profiles": d.Profiles, "active_profile_id": "test", "selected_node_tag": "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.store.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	load := func() *Store {
		s, err := NewStore(filepath.Dir(c.store.path))
		if err != nil {
			t.Fatal(err)
		}
		p, tag := s.ActiveProfile()
		if p == nil || p.ID != "test" || tag != "test" || len(p.Nodes) != 1 {
			t.Fatal("migration changed subscription")
		}
		return s
	}
	s := load()
	got := s.GetSettings()
	if !got.ProtectTunnel() || got.Failover.Mode != "smart" || !got.Failover.Notify || got.Failover.AutoReturn || got.Failover.BackgroundChecks || got.TunName != model.DefaultSettings().TunName {
		t.Fatal("legacy profile defaults")
	}
	got.KillSwitch = false
	got.Failover.Mode = "manual"
	got.Failover.Notify = false
	if err := s.UpdateSettings(got); err != nil {
		t.Fatal(err)
	}
	if next := load().GetSettings(); next.KillSwitch || next.Failover.Notify || next.Failover.Mode != "manual" {
		t.Fatal("explicit opt-out overwritten")
	}
}

func TestProtectionPriorityPatchWithoutTunnelRestart(t *testing.T) {
	c := newTestController(t, t.TempDir())
	core := useSyntheticCore(c)
	c.svcClient = &protectionService{}
	c.isAdmin = func() bool { return false }
	c.state = model.StateConnected
	c.store.data.Settings.Mode = model.ModeTUN
	c.store.data.Settings.OpenVPN.Enabled = false
	c.store.data.Settings.Failover.Priority = map[string][]string{"other": {"second"}}
	h := NewAPIMiddleware(c, nil)(nil)
	post := func(body string, want int) {
		t.Helper()
		if res := postSynthetic(h, "/api/settings", body); res.Code != want {
			t.Fatalf("status %d: %s", res.Code, res.Body)
		}
	}
	post(`{"failover":{"mode":"priority","priority":{"test":["NL","US"]}}}`, http.StatusOK)
	post(`{"failover":{"notify":false}}`, http.StatusOK)
	for _, body := range []string{
		`{"failover":{"mode":"all"}}`, `{"failover":{"priority":{"test":["auto"]}}}`,
		`{"failover":{"priority":{"test":["NL","NL"]}}}`, `{"failover":{"priority":{"test":[" "]}}}`,
		`{"direct_dns":"local"}`,
	} {
		post(body, http.StatusBadRequest)
	}
	changed := c.store.GetSettings()
	changed.Failover.Priority["test"][0] = "changed"
	delete(changed.Failover.Priority, "other")
	f := c.store.GetSettings().Failover
	if f.Mode != "priority" || f.Notify || !slices.Equal(f.Priority["test"], []string{"NL", "US"}) || !slices.Equal(f.Priority["other"], []string{"second"}) {
		t.Fatal("settings patch aliased or lost priorities")
	}
	if core.starts+core.stops != 0 {
		t.Fatal("backup selection changed the running tunnel")
	}
	if err := c.store.DeleteProfile("test"); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.store.GetSettings().Failover.Priority["test"]; ok {
		t.Fatal("orphan priority")
	}
}

type protectionService struct {
	confirmed *bool
	starts    int
	serviceClient
	stops   int
	stopErr error
}

func (*protectionService) EnsureReady(context.Context, string, bool) error { return nil }
func (s *protectionService) StartCore(context.Context, configgen.BuildInput) (int, *bool, error) {
	s.starts++
	return 0, s.confirmed, context.DeadlineExceeded
}
func (s *protectionService) StopCore(context.Context) error { s.stops++; return s.stopErr }

func TestProtectionSurvivesServiceCoreCrashUntilConfirmedDisconnect(t *testing.T) {
	c := newTestController(t, t.TempDir())
	svc := &protectionService{stopErr: context.DeadlineExceeded}
	c.svcClient = svc
	c.state, c.usingServiceCore, c.serviceGuard, c.protectionExpected = model.StateConnected, true, true, true
	c.store.data.Settings.Mode = model.ModeTUN
	c.observeService(t.Context(), c.sessionID, time.Now(), &service.DaemonStatusResponse{KillSwitchActive: true, LastError: "synthetic"}, nil)
	if c.state != model.StateError || !c.serviceGuard || c.usingServiceCore || svc.stops != 0 {
		t.Fatal("premature release after child exit")
	}
	h := NewAPIMiddleware(c, nil)(nil)
	for _, body := range []string{`{"kill_switch":false}`, `{"dry_run_mode":true}`, `{"mode":"system_proxy"}`} {
		if r := postSynthetic(h, "/api/settings", body); r.Code != http.StatusConflict {
			t.Fatalf("unexpected %d for %s", r.Code, body)
		}
	}
	if err := c.Disconnect(t.Context()); err == nil || !c.serviceGuard {
		t.Fatal("marked released despite IPC error")
	}
	oldSession := c.sessionID
	svc.stopErr = nil
	if err := c.Disconnect(t.Context()); err != nil || c.serviceGuard || svc.stops != 2 || c.state != model.StateDisconnected {
		t.Fatal("retry disconnect", err)
	}
	c.observeService(t.Context(), oldSession, time.Now(), &service.DaemonStatusResponse{KillSwitchActive: true}, nil)
	if c.serviceGuard {
		t.Fatal("late reply revived protection")
	}
}

func TestProtectionStartupFailureAllowsManualRecovery(t *testing.T) {
	for _, admin := range []bool{false, true} {
		armed := true
		for _, confirmed := range []*bool{nil, &armed} {
			c := newTestController(t, t.TempDir())
			core := useSyntheticCore(c)
			c.store.data.Settings.Mode = model.ModeTUN
			c.store.data.Settings.OpenVPN.Enabled = false
			c.isAdmin = func() bool { return admin }
			svc := &protectionService{confirmed: confirmed}
			c.svcClient = svc
			if err := c.Connect(t.Context()); err == nil || c.state != model.StateError || c.serviceGuard != (confirmed != nil) || c.servicePending != (confirmed == nil) || core.starts != 0 || svc.starts != 1 {
				t.Fatal("failure state did not retain service ownership", err)
			}
			if v := c.checkExternalIP(t.Context(), "direct", true); v.IP != "" {
				t.Fatal("direct IP lookup during protection")
			}
			if err := c.Disconnect(t.Context()); err != nil || c.serviceGuard || c.servicePending || svc.stops != 1 {
				t.Fatal("failed to release through service", err)
			}
		}
	}
}

func TestElevatedReconnectPreservesOriginalServiceGuard(t *testing.T) {
	c := newTestController(t, t.TempDir())
	core := useSyntheticCore(c)
	c.store.data.Settings.Mode = model.ModeTUN
	c.store.data.Settings.OpenVPN.Enabled = false
	svc := &protectionService{}
	c.svcClient = svc
	c.isAdmin = func() bool { return true }
	c.state, c.usingServiceCore, c.protectionExpected, c.serviceGuard = model.StateConnected, true, true, true
	if err := c.Connect(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if !c.servicePending || svc.starts != 1 || svc.stops != 0 || !c.serviceGuard || core.starts != 0 || core.stops != 0 {
		t.Fatal("lost previous owner during reconnect")
	}
	if err := c.Disconnect(t.Context()); err != nil || svc.stops != 1 {
		t.Fatal("disconnect", err)
	}
}

func TestLiveProfileOperationsPreserveFailoverScope(t *testing.T) {
	c := newTestController(t, t.TempDir())
	useSyntheticCore(c)
	c.state = model.StateConnected
	c.store.data.ActiveProfileID, c.store.data.SelectedNodeTag = "test", "test"
	p, err := c.ImportProfile(t.Context(), "new", "", "vless://00000000-0000-4000-8000-000000000001@192.0.2.11:443#Example")
	if err != nil {
		t.Fatal(err)
	}
	if id, tag := c.store.Selection(); id != "test" || tag != "test" {
		t.Fatal("import changed the live profile")
	}
	if err := c.DeleteProfile("test"); err == nil {
		t.Fatal("removed live profile")
	}
	if err := c.DeleteProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.currentRevisionLocked(p.ID, p.UpdatedAt); err == nil {
		t.Fatal("accepted deleted revision")
	}
}
