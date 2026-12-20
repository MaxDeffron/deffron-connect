package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"myvpn/internal/engine"
	"myvpn/internal/integrity"
	"myvpn/internal/model"
	"myvpn/internal/testkit"
)

func TestCloneSettingsKeepsEmptyAppListsAsArrays(t *testing.T) {
	var settings model.AppSettings
	settings.PerApp.Presets = []model.PerAppPreset{
		{ID: "empty", Targets: []model.AppTargetRule{}},
		{ID: "legacy", Targets: nil},
		{ID: "active", Targets: []model.AppTargetRule{{ID: "keep"}}},
	}
	got := cloneSettings(settings).PerApp
	for _, preset := range got.Presets {
		if preset.Targets == nil {
			t.Errorf("preset %s would serialize targets as null", preset.ID)
		}
	}
	if got.Targets == nil {
		t.Error("current targets would serialize as null")
	}
	got.Presets[2].Targets[0].ID = "changed"
	if settings.PerApp.Presets[2].Targets[0].ID != "keep" {
		t.Error("cloned targets share storage with saved settings")
	}
}

func TestEndToEndAPIDryRunAndSafeDebugBundle(t *testing.T) {
	tmpRoot := t.TempDir()

	bin := testkit.Runtime(t, integrity.Core)
	ctrl := newTestController(t, tmpRoot)
	ctrl.singBoxExe = filepath.Join(bin, "sing-box.exe")
	ctrl.localRunner = engine.NewRunner(ctrl.singBoxExe, ctrl.runtimeDir, ctrl.onLocalCoreExited)

	handler := NewAPIMiddleware(ctrl, nil)(nil)

	// 1. Проверяем дефолтные настройки пользователя
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var cfg model.AppSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if cfg.RemoteDNS != "8.8.8.8" || cfg.DirectDNS != "1.1.1.1" || cfg.DomainStrategy != model.StrategyPreferIPv4 || !cfg.StrictRoute || cfg.TLSTricks || cfg.DirectRu {
		t.Fatalf("дефолтные настройки не совпадают с ТЗ: %+v", cfg)
	}

	// 2. Импортируем подписку с VLESS Reality
	importBody := `{"name":"TestSub","raw_text":"vless://00000000-0000-4000-8000-000000000960@secret-edge.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&sid=1a2b&flow=xtls-rprx-vision#TestVLESS"}`
	req = httptest.NewRequest(http.MethodPost, "/api/profiles/import", bytes.NewBufferString(importBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ошибка импорта профиля (%d): %s", rec.Code, rec.Body.String())
	}

	// Real sing-box validation without entering dry run or touching the network.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/check-config", nil))
	var checked configCheck
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &checked) != nil || checked.Result != "ok" || checked.Routes == 0 || ctrl.store.GetSettings().DryRunMode {
		t.Fatalf("offline validation failed: HTTP %d %s", rec.Code, rec.Body.String())
	}

	// 3. Включаем Dry-Run и проверяем /api/connect (прогоняет реальный sing-box check без изменения живой сети!)
	cfg.DryRunMode = true
	cfg.DirectRu = true
	cfgJSON, _ := json.Marshal(cfg)
	req = httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(cfgJSON))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ошибка сохранения настроек: %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/connect", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Dry-Run connect вернул ошибку (%d): %s", rec.Code, rec.Body.String())
	}

	// 4. Выгружаем Safe Debug Bundle и убеждаемся, что секреты замаскированы
	req = httptest.NewRequest(http.MethodPost, "/api/debug-bundle", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var bundleResp struct {
		Bundle string `json:"bundle"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bundleResp)
	if strings.Contains(bundleResp.Bundle, "00000000-0000-4000-8000-000000000960") || strings.Contains(bundleResp.Bundle, "secret-edge.example.com") {
		t.Fatalf("обнаружена утечка секретов в /api/debug-bundle:\n%s", bundleResp.Bundle)
	}
	if !strings.Contains(bundleResp.Bundle, "<redacted>") {
		t.Fatal("в Safe Debug Bundle отсутствует маркер <redacted>")
	}
}

func TestComponentCheckUsesOnlyPortableBin(t *testing.T) {
	root := t.TempDir()
	ctrl := newTestController(t, root)
	handler := NewAPIMiddleware(ctrl, nil)(nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/components?path=private", nil))
	var checks []integrity.Check
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(rec.Body.Bytes(), &checks) != nil || len(checks) != 4 || checks[0].State != "missing" || checks[3].State != "optional" || strings.Contains(rec.Body.String(), filepath.Base(root)) || strings.Contains(rec.Body.String(), "private") {
		t.Fatalf("%d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/components", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatal(rec.Code)
	}
}
