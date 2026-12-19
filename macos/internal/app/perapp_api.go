package app

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"

	"myvpn/internal/perapp"
)

// NativeDialogs предоставляет коллбэки нативных диалогов выбора .app бандла / бинарника и папки из оболочки Wails.
type NativeDialogs struct {
	PickExe    func(lang string) (string, error)
	PickFolder func(lang string) (string, error)
}

func registerPerAppRoutes(mux *http.ServeMux, dialogs *NativeDialogs) {
	mux.HandleFunc("/api/perapp/scan", func(w http.ResponseWriter, _ *http.Request) {
		apps := perapp.ScanSystemApps()
		writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
	})

	mux.HandleFunc("/api/perapp/pick-exe", func(w http.ResponseWriter, r *http.Request) {
		if dialogs == nil || dialogs.PickExe == nil {
			writeJSON(w, http.StatusOK, map[string]any{"selected": false})
			return
		}
		chosen, err := dialogs.PickExe(r.URL.Query().Get("lang"))
		if err != nil || chosen == "" {
			writeJSON(w, http.StatusOK, map[string]any{"selected": false})
			return
		}
		clean := filepath.Clean(chosen)
		kind := "exe"
		if strings.HasSuffix(strings.ToLower(clean), ".app") {
			kind = "app"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"selected": true,
			"app": perapp.DiscoveredApp{
				Name:        perapp.ReadExeDisplayName(clean),
				Kind:        kind,
				Value:       clean,
				Category:    "manual",
				IconDataURL: perapp.ExtractIconDataURL(clean),
			},
		})
	})

	mux.HandleFunc("/api/perapp/pick-folder", func(w http.ResponseWriter, r *http.Request) {
		if dialogs == nil || dialogs.PickFolder == nil {
			writeJSON(w, http.StatusOK, map[string]any{"selected": false})
			return
		}
		chosen, err := dialogs.PickFolder(r.URL.Query().Get("lang"))
		if err != nil || chosen == "" {
			writeJSON(w, http.StatusOK, map[string]any{"selected": false})
			return
		}
		clean := filepath.Clean(chosen)
		kind := "folder"
		name := filepath.Base(clean)
		if strings.HasSuffix(strings.ToLower(clean), ".app") {
			kind = "app"
			name = perapp.ReadExeDisplayName(clean)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"selected": true,
			"app": perapp.DiscoveredApp{
				Name:        name,
				Kind:        kind,
				Value:       clean,
				Category:    "manual",
				IconDataURL: perapp.ExtractIconDataURL(clean),
			},
		})
	})

	mux.HandleFunc("/api/perapp/icons", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Paths []string `json:"paths"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		icons := make(map[string]string, len(req.Paths))
		for _, p := range req.Paths {
			if p != "" {
				if dataURL := perapp.ExtractIconDataURL(p); dataURL != "" {
					icons[p] = dataURL
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"icons": icons})
	})
}
