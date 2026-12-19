package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

// NewAPIMiddleware перехватывает запросы /api/* внутри Wails AssetServer (без открытия внешнего TCP-порта!).
func NewAPIMiddleware(ctrl *Controller, onCopyClipboard func(text string) error, dialogs ...*NativeDialogs) func(next http.Handler) http.Handler {
	var dlg *NativeDialogs
	if len(dialogs) > 0 {
		dlg = dialogs[0]
	}
	mux := buildAPIMux(ctrl, onCopyClipboard, dlg)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				mux.ServeHTTP(w, r)
				return
			}
			if next != nil {
				next.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
		})
	}
}

func buildAPIMux(ctrl *Controller, onCopyClipboard func(text string) error, dialogs *NativeDialogs) *http.ServeMux {
	mux := http.NewServeMux()
	registerPerAppRoutes(mux, dialogs)
	registerRulesRoutes(mux, ctrl)
	mux.HandleFunc("POST /api/check-config", ctrl.handleConfigCheck)

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Status(r.Context()))
	})

	mux.HandleFunc("/api/profiles", func(w http.ResponseWriter, _ *http.Request) {
		profiles, activeID, selectedNode := ctrl.Store().GetProfiles()
		writeJSON(w, http.StatusOK, map[string]any{
			"profiles":          profiles,
			"active_profile_id": activeID,
			"selected_node_tag": selectedNode,
		})
	})

	mux.HandleFunc("/api/profiles/import", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name       string              `json:"name"`
			URL        string              `json:"url"`
			RawText    string              `json:"raw_text"`
			ClientMode model.SubClientMode `json:"client_mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := ctrl.ImportProfile(r.Context(), req.Name, req.URL, req.RawText, req.ClientMode)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	})

	mux.HandleFunc("/api/profiles/refresh", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID         string              `json:"id"`
			ClientMode model.SubClientMode `json:"client_mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		p, err := ctrl.RefreshProfile(r.Context(), req.ID, req.ClientMode)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	})

	mux.HandleFunc("/api/profiles/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := ctrl.Store().DeleteProfile(req.ID); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/api/nodes/select", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ProfileID string `json:"profile_id"`
			NodeTag   string `json:"node_tag"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if err := ctrl.SelectNode(r.Context(), req.ProfileID, req.NodeTag); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/api/nodes/ping", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ProfileID string `json:"profile_id"`
			NodeTag   string `json:"node_tag"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		p, err := ctrl.PingNodes(r.Context(), req.ProfileID, req.NodeTag)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	})

	mux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.Connect(r.Context()); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, ctrl.Status(r.Context()))
	})

	mux.HandleFunc("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.Disconnect(r.Context()); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, ctrl.Status(r.Context()))
	})

	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Store().GetSettings())
	})
	mux.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var next model.AppSettings
		if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if code, err := ctrl.applySettings(r.Context(), next); err != nil {
			writeErr(w, code, err)
			return
		}
		// Если модуль DPI сейчас запущен — горячо переприменяем его стратегию/фильтры
		if !next.DryRunMode && ctrl.Status(r.Context()).DPI.Running {
			if err := ctrl.StartDPI(r.Context()); err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
		}
		writeJSON(w, http.StatusOK, ctrl.Store().GetSettings())
	})

	mux.HandleFunc("/api/dpi/presets", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"presets": ctrl.ListDPIPresets()})
	})

	mux.HandleFunc("/api/dpi/start", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.StartDPI(r.Context()); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, ctrl.Status(r.Context()))
	})

	mux.HandleFunc("/api/dpi/stop", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.StopDPI(r.Context()); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, ctrl.Status(r.Context()))
	})

	mux.HandleFunc("/api/ip", ctrl.handleExternalIP)

	mux.HandleFunc("/api/connections", func(w http.ResponseWriter, r *http.Request) {
		if !ctrl.isConnected() {
			writeJSON(w, http.StatusOK, map[string]any{"connections": []model.LiveConnection{}})
			return
		}
		conns, upTot, downTot, err := ctrl.clash().GetConnections(r.Context())
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"connections": []model.LiveConnection{}, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"connections": conns, "up_total": upTot, "down_total": downTot})
	})

	mux.HandleFunc("/api/connections/close", func(w http.ResponseWriter, r *http.Request) {
		_ = ctrl.clash().CloseAllConnections(r.Context())
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"logs": ctrl.RecentLogs(r.Context())})
	})

	mux.HandleFunc("/api/service/install", func(w http.ResponseWriter, _ *http.Request) {
		if err := ctrl.InstallService(); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/api/service/uninstall", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.UninstallService(r.Context()); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	registerHealRoute(mux, ctrl.EmergencyReset)

	mux.HandleFunc("/api/debug-bundle", func(w http.ResponseWriter, r *http.Request) {
		bundle := ctrl.BuildDebugBundle(r.Context())
		copied := false
		if r.Method == http.MethodPost && onCopyClipboard != nil {
			copied = onCopyClipboard(bundle) == nil
		}
		writeJSON(w, http.StatusOK, map[string]any{"bundle": bundle, "copied": copied})
	})

	return mux
}

func registerHealRoute(mux *http.ServeMux, reset func(context.Context, bool) netguard.HealReport) {
	mux.HandleFunc("POST /api/heal", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			DryRun *bool `json:"dry_run"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.DryRun == nil || dec.Decode(&struct{}{}) != io.EOF {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("укажите dry_run (true или false)"))
			return
		}
		writeJSON(w, http.StatusOK, reset(r.Context(), *req.DryRun))
	})
}

// Смена режима и перезапуск выполняются вместе, чтобы параллельный Disconnect
// или запущенный ранее Connect не применили настройки другого сеанса.
func (c *Controller) applySettings(ctx context.Context, next model.AppSettings) (int, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if next.Mode != model.ModeTUN && next.Mode != model.ModeTUNAndProxy && next.Mode != model.ModeSystemProxy {
		return http.StatusBadRequest, fmt.Errorf("укажите режим подключения")
	}
	c.mu.Lock()
	connected := c.state == model.StateConnected
	active := connected || c.usingServiceCore || c.usingServiceDPI
	stopping := c.shuttingDown
	c.mu.Unlock()
	if stopping {
		return http.StatusConflict, fmt.Errorf("приложение завершает работу")
	}
	if next.DryRunMode && (active || c.localDPI.Status().Running) {
		return http.StatusConflict, fmt.Errorf("перед включением Dry Run отключите VPN и DPI")
	}

	prev := c.store.GetSettings()
	if err := c.store.UpdateSettings(next); err != nil {
		return http.StatusInternalServerError, err
	}
	if next.DryRunMode {
		c.mu.Lock()
		c.resetExitIPLocked()
		c.mu.Unlock()
		c.ovpnWatcher.Stop()
		return http.StatusOK, nil
	}
	if err := c.ApplyStartupPreferences(prev, next); err != nil {
		_ = c.store.UpdateSettings(prev)
		return http.StatusBadRequest, err
	}
	if !connected || !next.OpenVPN.Enabled {
		c.SyncOpenVPNWatcher()
	}
	if connected {
		if err := c.connectLocked(ctx); err != nil {
			if c.isConnected() {
				_ = c.store.UpdateSettings(prev)
				c.SyncOpenVPNWatcher()
			}
			return http.StatusBadRequest, err
		}
	}
	return http.StatusOK, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
