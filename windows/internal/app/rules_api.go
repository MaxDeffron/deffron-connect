package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"myvpn/internal/model"
	"myvpn/internal/rulescatalog"
)

func registerRulesRoutes(mux *http.ServeMux, ctrl *Controller) {
	mux.HandleFunc("/api/rules/catalog", func(w http.ResponseWriter, r *http.Request) {
		settings := ctrl.Store().GetSettings()
		st := ctrl.Status(r.Context())
		groups := rulescatalog.BuildCatalog(settings, st.DPI.Running)
		writeJSON(w, http.StatusOK, map[string]any{
			"groups": groups,
		})
	})

	mux.HandleFunc("/api/rules/override", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("ожидался POST"))
			return
		}
		var req struct {
			Action  string `json:"action"` // "toggle_builtin" | "add_item" | "remove_item" | "reset_group"
			GroupID string `json:"group_id"`
			Value   string `json:"value"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}

		groupID := strings.TrimSpace(req.GroupID)
		val := strings.TrimSpace(req.Value)
		if groupID == "" {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("не указан group_id"))
			return
		}

		code, err := ctrl.changeSettings(r.Context(), func(settings *model.AppSettings) error {
			if settings.RuleOverrides.DisabledBuiltins == nil {
				settings.RuleOverrides.DisabledBuiltins = map[string][]string{}
			}
			if settings.RuleOverrides.AddedItems == nil {
				settings.RuleOverrides.AddedItems = map[string][]string{}
			}

			switch req.Action {
			case "toggle_builtin":
				if val == "" {
					return fmt.Errorf("пустое значение элемента")
				}
				cur := settings.RuleOverrides.DisabledBuiltins[groupID]
				filtered := removeCaseInsensitive(cur, val)
				if !req.Enabled {
					filtered = append(filtered, val)
				}
				if len(filtered) == 0 {
					delete(settings.RuleOverrides.DisabledBuiltins, groupID)
				} else {
					settings.RuleOverrides.DisabledBuiltins[groupID] = filtered
				}

			case "add_item":
				clean := strings.ToLower(strings.TrimSpace(val))
				if clean == "" || strings.ContainsAny(clean, " \t\\") {
					return fmt.Errorf("некорректный домен или подсеть")
				}
				// Если пользователь добавляет ранее отключённый встроенный пункт — просто снова включаем его
				settings.RuleOverrides.DisabledBuiltins[groupID] = removeCaseInsensitive(settings.RuleOverrides.DisabledBuiltins[groupID], clean)
				if len(settings.RuleOverrides.DisabledBuiltins[groupID]) == 0 {
					delete(settings.RuleOverrides.DisabledBuiltins, groupID)
				}
				curAdded := removeCaseInsensitive(settings.RuleOverrides.AddedItems[groupID], clean)
				settings.RuleOverrides.AddedItems[groupID] = append(curAdded, clean)

			case "remove_item":
				settings.RuleOverrides.AddedItems[groupID] = removeCaseInsensitive(settings.RuleOverrides.AddedItems[groupID], val)
				if len(settings.RuleOverrides.AddedItems[groupID]) == 0 {
					delete(settings.RuleOverrides.AddedItems, groupID)
				}
				if groupID == rulescatalog.GroupDPIWeb {
					settings.DPI.CustomDomains = removeCaseInsensitive(settings.DPI.CustomDomains, val)
				}

			case "reset_group":
				delete(settings.RuleOverrides.DisabledBuiltins, groupID)
				delete(settings.RuleOverrides.AddedItems, groupID)
				if groupID == rulescatalog.GroupDPIWeb {
					settings.DPI.CustomDomains = []string{}
				}

			default:
				return fmt.Errorf("неизвестное действие %q", req.Action)
			}

			return nil
		})
		if err != nil {
			writeErr(w, code, err)
			return
		}

		updated := ctrl.Store().GetSettings()
		writeJSON(w, http.StatusOK, map[string]any{
			"settings": updated,
			"groups":   rulescatalog.BuildCatalog(updated, ctrl.Status(r.Context()).DPI.Running),
		})
	})
}

func removeCaseInsensitive(slice []string, target string) []string {
	t := strings.ToLower(strings.TrimSpace(target))
	if len(slice) == 0 {
		return nil
	}
	var out []string
	for _, s := range slice {
		if strings.ToLower(strings.TrimSpace(s)) != t {
			out = append(out, s)
		}
	}
	return out
}
