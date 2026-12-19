package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

// Construct an isolated controller. Production startup registers autostart,
// probes the host, reads the machine ID and can trigger network recovery.
func newTestController(t *testing.T, root string) *Controller {
	t.Helper()
	dir := filepath.Join(root, "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := model.DefaultSettings()
	settings.DeviceHWID = "test-device-0001"
	settings.ClashAPISecret = "test-secret"
	store := &Store{
		path: filepath.Join(dir, "app-state.json"),
		data: persistedState{Settings: settings, SelectedNodeTag: "auto"},
	}
	return newController(filepath.Join(root, "bin"), dir, store)
}

func TestDryRunDoesNotReplaceActiveSession(t *testing.T) {
	c := newTestController(t, t.TempDir())
	start := time.Now()
	c.state, c.startedAt = model.StateConnected, &start
	settings := c.store.GetSettings()
	settings.DryRunMode = true
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body))
	NewAPIMiddleware(c, nil)(nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || c.store.GetSettings().DryRunMode || !c.isConnected() || c.startedAt != &start {
		t.Fatalf("active session was not preserved: HTTP %d, state %s", rec.Code, c.state)
	}
}

func TestDryRunLeavesJournalAlone(t *testing.T) {
	c := newTestController(t, t.TempDir())
	settings := c.store.GetSettings()
	settings.DryRunMode = true
	settings.OpenVPN.Enabled = true
	if _, err := c.applySettings(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	if err := c.journal.Save(&netguard.GuardJournal{TunActive: true, SingBoxPID: 123}); err != nil {
		t.Fatal(err)
	}
	handler := http.NewServeMux()
	registerHealRoute(handler, func(ctx context.Context, dryRun bool) netguard.HealReport {
		if !dryRun {
			t.Fatal("malformed request attempted a real reset")
		}
		return c.EmergencyReset(ctx, true)
	})
	for _, tc := range []struct {
		method     string
		body       string
		wantStatus int
	}{
		{http.MethodGet, "", http.StatusMethodNotAllowed},
		{http.MethodPost, "", http.StatusBadRequest},
		{http.MethodPost, "{}", http.StatusBadRequest},
		{http.MethodPost, `{"dry_run":null}`, http.StatusBadRequest},
		{http.MethodPost, `{"dry_run":false} trailing`, http.StatusBadRequest},
		{http.MethodPost, `{"dry_run":true}`, http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, "/api/heal", bytes.NewBufferString(tc.body)))
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s /api/heal %q: got %d, want %d", tc.method, tc.body, rec.Code, tc.wantStatus)
		}
		if rec.Code == http.StatusOK {
			var rep netguard.HealReport
			if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil || !rep.DryRun || len(rep.Actions) == 0 {
				t.Fatalf("invalid preview: %s", rec.Body)
			}
		}
	}
	if err := c.Disconnect(t.Context()); err != nil {
		t.Fatal(err)
	}
	c.ShutdownApp(t.Context())
	j, err := c.journal.Load()
	if err != nil || j == nil || !j.TunActive || j.SingBoxPID != 123 {
		t.Fatalf("dry run changed the existing journal: %+v %v", j, err)
	}
	if _, err := os.Stat(filepath.Join(c.dataDir, "ipc.token")); !os.IsNotExist(err) {
		t.Fatal("dry run accessed service credentials")
	}
}

func TestFailedSettingsReloadKeepsCurrentSession(t *testing.T) {
	c := newTestController(t, t.TempDir())
	start := time.Now()
	c.state, c.startedAt = model.StateConnected, &start
	c.cachedExitIP = ExternalIPInfo{IP: "192.0.2.1", ViaVPN: true}
	prev := c.store.GetSettings()
	next := prev
	next.MixedPort++
	// No profile is loaded, so the replacement configuration cannot be built.
	if _, err := c.applySettings(t.Context(), next); err == nil {
		t.Fatal("expected a configuration error")
	}
	if c.store.GetSettings().MixedPort != prev.MixedPort || !c.isConnected() || c.startedAt != &start || c.cachedExitIP.IP == "" {
		t.Fatal("failed reload lost the live session or saved the rejected settings")
	}
}

func TestStaleCallbacksDoNotReplaceCurrentSession(t *testing.T) {
	c := newTestController(t, t.TempDir())
	if err := c.reconnectIfConnected(t.Context()); err != nil || c.state != model.StateDisconnected {
		t.Fatalf("reconnect after disconnect: %v, state %s", err, c.state)
	}
	c.state, c.usingServiceCore = model.StateConnected, true
	c.streamCancel = func() { t.Fatal("stale exit canceled the active service session") }
	c.onLocalCoreExited(errors.New("exit from previous process"))
	if !c.isConnected() || c.lastError != "" {
		t.Fatal("stale exit affected the active service session")
	}
}

func TestFailedSettingsSaveDoesNotChangeMemory(t *testing.T) {
	c := newTestController(t, t.TempDir())
	settings := c.store.GetSettings()
	settings.DryRunMode = true
	c.store.path = filepath.Join(c.dataDir, "no-such-directory", "settings.json")
	if err := c.store.UpdateSettings(settings); err == nil || c.store.GetSettings().DryRunMode {
		t.Fatal("failed save changed in-memory settings")
	}
}

func TestFailedProfileSwitchKeepsLiveSelection(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.store.data.ActiveProfileID = "live"
	c.store.data.Profiles = []model.Profile{{ID: "live"}, {ID: "empty"}}
	if err := c.SelectNode(t.Context(), "empty", "new"); err == nil {
		t.Fatal("expected an empty profile to fail")
	}
	if id, tag := c.store.Selection(); id != "live" || tag != "auto" || !c.isConnected() {
		t.Fatalf("lost previous selection: id=%q tag=%q session=%s", id, tag, c.state)
	}
}
