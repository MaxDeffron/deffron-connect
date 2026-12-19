package configgen

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"myvpn/internal/model"
)

// applyLayer2PerApp реализует Per-App Split Tunneling для macOS (.app бандлы, папки и бинарники).
// В конвейере:
//   - при Blacklist («Мимо VPN») стоит ДО Layer 3 и Layer 4, поэтому исключённые приложения получают прямой доступ и нативный WebRTC;
//   - при Whitelist («Только в VPN») стоит ПОСЛЕ Layer 3 (.ru / Яндекс), и если включён BlockWebRTC, блокирует STUN
//     строго для проксируемых приложений из Белого списка (при этом Яндекс.Телемост в них уже ушёл в direct на Layer 3!).
func applyLayer2PerApp(ctx *BuildContext, settings model.AppSettings) {
	mode := settings.PerApp.Mode
	if mode != model.PerAppWhitelist && mode != model.PerAppBlacklist {
		return
	}

	var procNames []string
	var procPaths []string
	var folderRegexes []string

	addRegex := func(rx string) {
		if rx != "" && !slices.Contains(folderRegexes, rx) {
			folderRegexes = append(folderRegexes, rx)
		}
	}

	for _, t := range settings.PerApp.Targets {
		if !t.Enabled {
			continue
		}
		val := strings.TrimSpace(t.Value)
		if val == "" {
			continue
		}

		// На macOS .app — это папка-бандл (включающая Helpers/Frameworks с сетевыми подпроцессами, например Chrome Helper).
		// Всегда накрываем весь .app бандл целиком регулярным выражением!
		if bundleRoot, ok := DetectMacAppBundleRoot(val); ok {
			addRegex(BuildFolderRegex(bundleRoot))
			continue
		}

		if t.Kind == "folder" || t.Kind == "app" {
			addRegex(BuildFolderRegex(val))
			continue
		}

		if strings.ContainsAny(val, `/\`) {
			clean := normalizeUnixOrWinPath(val)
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

// DetectMacAppBundleRoot находит корень бандла `/.../Name.app`, если передан сам `.app` или путь к бинарнику внутри `.app/Contents/...`.
func DetectMacAppBundleRoot(rawPath string) (string, bool) {
	slash := normalizeUnixOrWinPath(rawPath)
	lower := strings.ToLower(slash)
	if strings.HasSuffix(lower, ".app") {
		return slash, true
	}
	if idx := strings.Index(lower, ".app/"); idx != -1 {
		return slash[:idx+4], true
	}
	return "", false
}

// BuildFolderRegex строит регистронезависимое регулярное выражение для всех бинарников и Helper-подпроцессов внутри .app или папки.
func BuildFolderRegex(folderPath string) string {
	clean := normalizeUnixOrWinPath(folderPath)
	if clean == "" || clean == "." || clean == "/" {
		return ""
	}
	if !strings.HasSuffix(clean, "/") {
		clean += "/"
	}
	return `(?i)^` + regexp.QuoteMeta(clean) + `.*`
}

func normalizeUnixOrWinPath(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, `\`, `/`))
	if s == "" {
		return ""
	}
	// Сохраняем ведущий слэш для macOS путей (/Applications/...) даже при запуске тестов на Windows
	if strings.HasPrefix(s, "/") {
		return path.Clean(s)
	}
	return filepath.ToSlash(filepath.Clean(s))
}
