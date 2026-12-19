package configgen

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"myvpn/internal/model"
)

// applyLayer2PerApp реализует Этап 3: Per-App Split Tunneling (Белый и Чёрный списки .exe и целых папок игр).
// Стоит строго после Layer 1 (OpenVPN) и перед Layer 3 (.ru / Custom).
func applyLayer2PerApp(ctx *BuildContext, settings model.AppSettings) {
	mode := settings.PerApp.Mode
	if mode != model.PerAppWhitelist && mode != model.PerAppBlacklist {
		return
	}

	var procNames []string
	var procPaths []string
	var folderRegexes []string

	for _, t := range settings.PerApp.Targets {
		if !t.Enabled {
			continue
		}
		val := strings.TrimSpace(t.Value)
		if val == "" {
			continue
		}

		if t.Kind == "folder" {
			if rx := BuildFolderRegex(val); rx != "" && !slices.Contains(folderRegexes, rx) {
				folderRegexes = append(folderRegexes, rx)
			}
			continue
		}

		// Для Squirrel-приложений (например Discord в AppData\Local\Discord\app-1.0.9xxx\Discord.exe)
		// автоматически используем папку родителя, чтобы авто-обновления версии не ломали правило!
		if parentFolder, ok := detectVersionedAppFolder(val); ok {
			if rx := BuildFolderRegex(parentFolder); rx != "" && !slices.Contains(folderRegexes, rx) {
				folderRegexes = append(folderRegexes, rx)
			}
			continue
		}

		if strings.ContainsAny(val, `\/`) {
			clean := filepath.Clean(val)
			if !slices.Contains(procPaths, clean) {
				procPaths = append(procPaths, clean)
			}
		} else {
			if !slices.Contains(procNames, val) {
				procNames = append(procNames, val)
			}
		}
	}

	outbound := TagDirect
	if mode == model.PerAppWhitelist {
		outbound = TagProxySelect
		if settings.BlockWebRTC {
			appendProcessRules(ctx, RouteRule{Action: "reject", Protocol: []string{"stun"}}, procNames, procPaths, folderRegexes)
		}
	}
	appendProcessRules(ctx, RouteRule{Action: "route", Outbound: outbound}, procNames, procPaths, folderRegexes)
}

// sing-box ANDs different process fields on one rule. Each group here is an
// alternative, so keep their priority but never emit a catch-all for an empty group.
func appendProcessRules(ctx *BuildContext, base RouteRule, names, paths, regexes []string) {
	if len(names) > 0 {
		r := base
		r.ProcessName = names
		ctx.RouteRules = append(ctx.RouteRules, r)
	}
	if len(paths) > 0 {
		r := base
		r.ProcessPath = paths
		ctx.RouteRules = append(ctx.RouteRules, r)
	}
	if len(regexes) > 0 {
		r := base
		r.ProcessPathRegex = regexes
		ctx.RouteRules = append(ctx.RouteRules, r)
	}
}

// BuildFolderRegex строит регистронезависимое регулярное выражение для всех .exe внутри папки игры и её подпапок.
func BuildFolderRegex(folderPath string) string {
	clean := strings.TrimSpace(folderPath)
	if clean == "" {
		return ""
	}
	clean = filepath.Clean(clean)
	if !strings.HasSuffix(clean, `\`) {
		clean += `\`
	}
	return `(?i)^` + regexp.QuoteMeta(clean) + `.*`
}

func detectVersionedAppFolder(exePath string) (string, bool) {
	clean := filepath.Clean(exePath)
	dir := filepath.Dir(clean)
	base := strings.ToLower(filepath.Base(dir))
	if strings.HasPrefix(base, "app-") {
		parent := filepath.Dir(dir)
		if parent != "" && parent != "." && parent != `\` {
			return parent, true
		}
	}
	return "", false
}
