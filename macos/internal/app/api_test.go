package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"myvpn/internal/model"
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

func locateTestSingBox() (string, string) {
	candidates := []struct {
		src  string
		name string
	}{
		{filepath.Join("..", "..", "bin", "sing-box"), "sing-box"},
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates,
			struct{ src, name string }{filepath.Join("..", "..", "bin", "sing-box.exe"), "sing-box.exe"},
			struct{ src, name string }{filepath.Join("..", "..", "..", "my-vpn", "bin", "sing-box.exe"), "sing-box.exe"},
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c.src); err == nil && !st.IsDir() {
			return c.src, c.name
		}
	}
	return "", ""
}

func TestEndToEndAPIDryRunAndSafeDebugBundle(t *testing.T) {
	tmpRoot := t.TempDir()

	srcBin, dstName := locateTestSingBox()
	if srcBin == "" {
		t.Skip("бинарник sing-box не найден для интеграционного теста")
	}
	data, err := os.ReadFile(srcBin)
	if err != nil {
		t.Fatalf("read sing-box: %v", err)
	}
	_ = os.MkdirAll(filepath.Join(tmpRoot, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(tmpRoot, "bin", dstName), data, 0o755)

	ctrl := newTestController(t, tmpRoot)
	handler := NewAPIMiddleware(ctrl, nil)(nil)

	// 1. Проверяем дефолтные настройки macOS-клиента
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var cfg model.AppSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if cfg.RemoteDNS != "8.8.8.8" || cfg.DirectDNS != "1.1.1.1" || cfg.DomainStrategy != model.StrategyPreferIPv4 || !cfg.StrictRoute || cfg.TunName != "" {
		t.Fatalf("дефолтные настройки macOS не совпадают с ожидаемыми: %+v", cfg)
	}

	// 2. Импортируем подписку с NY VLESS Reality
	importBody := `{"name":"NYSub","raw_text":"vless://00000000-0000-4000-8000-000000000960@ny-edge.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM&sid=1a2b&flow=xtls-rprx-vision#NYReality"}`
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

	// 3. Включаем Dry-Run + DirectRu + PerApp Blacklist (Yandex Telemost.app) и проверяем /api/connect
	cfg.DryRunMode = true
	cfg.DirectRu = true
	cfg.BlockWebRTC = true
	cfg.PerApp.Mode = model.PerAppBlacklist
	cfg.PerApp.Targets = []model.AppTargetRule{
		{ID: "tm", Enabled: true, Kind: "app", Name: "Yandex Telemost", Value: "/Applications/Yandex Telemost.app"},
	}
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

	// 4. Проверяем Safe Debug Bundle (отсутствие утечки секретов)
	req = httptest.NewRequest(http.MethodPost, "/api/debug-bundle", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var bundleResp struct {
		Bundle string `json:"bundle"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bundleResp)
	if strings.Contains(bundleResp.Bundle, "00000000-0000-4000-8000-000000000960") || strings.Contains(bundleResp.Bundle, "ny-edge.example.com") {
		t.Fatalf("обнаружена утечка секретов в /api/debug-bundle:\n%s", bundleResp.Bundle)
	}
	if !strings.Contains(bundleResp.Bundle, "<redacted>") {
		t.Fatal("в Safe Debug Bundle отсутствует маркер <redacted>")
	}
}
