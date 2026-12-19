package perapp

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// DiscoveredApp представляет найденное приложение macOS (.app) или папку игры Steam.
type DiscoveredApp struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`     // "app" | "exe" | "folder"
	Value       string `json:"value"`    // путь к /Applications/Name.app или папке игры
	Category    string `json:"category"` // "game" | "running" | "installed" | "manual"
	IconDataURL string `json:"icon_data_url,omitempty"`
}

var (
	vdfPathRe    = regexp.MustCompile(`"path"\s+"([^"]+)"`)
	acfNameRe    = regexp.MustCompile(`"name"\s+"([^"]+)"`)
	acfInstallRe = regexp.MustCompile(`"installdir"\s+"([^"]+)"`)
	plistKeyRe   = regexp.MustCompile(`(?s)<key>\s*(CFBundleDisplayName|CFBundleName)\s*</key>\s*<string>\s*([^<]+?)\s*</string>`)
)

// ScanSystemApps сканирует запущенные программы, /Applications/*.app, ~/Applications/*.app и Steam на macOS.
func ScanSystemApps() []DiscoveredApp {
	seen := make(map[string]bool)
	var result []DiscoveredApp

	addUnique := func(app DiscoveredApp) {
		key := strings.ToLower(filepath.Clean(app.Value))
		if key == "" || key == "." || seen[key] {
			return
		}
		seen[key] = true
		result = append(result, app)
	}

	for _, g := range scanMacSteamLibraries() {
		addUnique(g)
	}
	for _, r := range scanRunningMacApps() {
		addUnique(r)
	}
	for _, inst := range scanInstalledMacApps() {
		addUnique(inst)
	}
	return result
}

// ReadExeDisplayName читает красивое название программы из Contents/Info.plist бандла .app (или имени файла).
func ReadExeDisplayName(targetPath string) string {
	clean := filepath.Clean(targetPath)
	base := filepath.Base(clean)
	fallback := strings.TrimSuffix(base, filepath.Ext(base))

	bundlePath := clean
	lower := strings.ToLower(filepath.ToSlash(clean))
	if idx := strings.Index(lower, ".app/"); idx != -1 {
		bundlePath = filepath.FromSlash(filepath.ToSlash(clean)[:idx+4])
		fallback = strings.TrimSuffix(filepath.Base(bundlePath), ".app")
	}

	if strings.HasSuffix(strings.ToLower(bundlePath), ".app") {
		plistPath := filepath.Join(bundlePath, "Contents", "Info.plist")
		if title := parseBundleNameFromInfoPlist(plistPath); title != "" {
			return title
		}
	}
	return fallback
}

func parseBundleNameFromInfoPlist(plistPath string) string {
	b, err := os.ReadFile(plistPath)
	if err != nil {
		return ""
	}
	matches := plistKeyRe.FindAllStringSubmatch(string(b), -1)
	var fallbackName string
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		key := strings.TrimSpace(m[1])
		val := strings.TrimSpace(m[2])
		if val == "" || strings.HasPrefix(val, "$(") {
			continue
		}
		if key == "CFBundleDisplayName" {
			return val
		}
		if fallbackName == "" {
			fallbackName = val
		}
	}
	return fallbackName
}

// ExtractIconDataURL возвращает пустую строку в лёгкой сборке без CGo (UI рисует аккуратные векторные иконки coss ui).
func ExtractIconDataURL(_ string) string {
	return ""
}

func scanInstalledMacApps() []DiscoveredApp {
	home, _ := os.UserHomeDir()
	dirs := []string{"/Applications", "/System/Applications"}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "Applications"))
	}

	var apps []DiscoveredApp
	for _, dir := range dirs {
		matches, err := filepath.Glob(filepath.Join(dir, "*.app"))
		if err != nil {
			continue
		}
		for _, appPath := range matches {
			baseLower := strings.ToLower(filepath.Base(appPath))
			if isOurMacAppName(baseLower) || strings.Contains(baseLower, "uninstall") {
				continue
			}
			apps = append(apps, DiscoveredApp{
				Name:     ReadExeDisplayName(appPath),
				Kind:     "app",
				Value:    appPath,
				Category: "installed",
			})
		}
	}
	sort.Slice(apps, func(i, j int) bool { return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name) })
	return apps
}

func scanRunningMacApps() []DiscoveredApp {
	if runtime.GOOS != "darwin" {
		return nil
	}
	out, err := exec.Command("/bin/ps", "-axo", "comm=").Output()
	if err != nil {
		return nil
	}

	seenBundle := make(map[string]bool)
	var apps []DiscoveredApp
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		idx := strings.Index(lower, ".app/contents/macos/")
		if idx == -1 {
			continue
		}
		bundlePath := p[:idx+4]
		// Игнорируем системные фоновые службы CoreServices и внутренние Helper-бандлы внутри другого .app
		if strings.HasPrefix(lower, "/system/library/") || strings.Count(lower[:idx+4], ".app") > 1 {
			continue
		}
		if isOurMacAppName(strings.ToLower(filepath.Base(bundlePath))) {
			continue
		}
		key := strings.ToLower(bundlePath)
		if seenBundle[key] {
			continue
		}
		seenBundle[key] = true
		apps = append(apps, DiscoveredApp{
			Name:     ReadExeDisplayName(bundlePath),
			Kind:     "app",
			Value:    bundlePath,
			Category: "running",
		})
	}
	sort.Slice(apps, func(i, j int) bool { return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name) })
	return apps
}

func isOurMacAppName(baseLower string) bool {
	return strings.Contains(baseLower, "myvpn") ||
		strings.Contains(baseLower, "deffron connect") ||
		strings.Contains(baseLower, "deffronconnect") ||
		strings.Contains(baseLower, "deffron vpn") ||
		strings.Contains(baseLower, "deffronvpn")
}

func scanMacSteamLibraries() []DiscoveredApp {
	home, _ := os.UserHomeDir()
	if home == "" {
		return nil
	}
	steamRoot := filepath.Join(home, "Library", "Application Support", "Steam")
	st, err := os.Stat(steamRoot)
	if err != nil || !st.IsDir() {
		return nil
	}

	libDirs := []string{filepath.Join(steamRoot, "steamapps")}
	if vdfBytes, err := os.ReadFile(filepath.Join(steamRoot, "steamapps", "libraryfolders.vdf")); err == nil {
		for _, m := range vdfPathRe.FindAllStringSubmatch(string(vdfBytes), -1) {
			libDirs = append(libDirs, filepath.Join(filepath.Clean(m[1]), "steamapps"))
		}
	}

	var games []DiscoveredApp
	for _, saDir := range libDirs {
		manifests, _ := filepath.Glob(filepath.Join(saDir, "appmanifest_*.acf"))
		for _, mf := range manifests {
			b, err := os.ReadFile(mf)
			if err != nil {
				continue
			}
			txt := string(b)
			nameMatch := acfNameRe.FindStringSubmatch(txt)
			dirMatch := acfInstallRe.FindStringSubmatch(txt)
			if len(nameMatch) < 2 || len(dirMatch) < 2 {
				continue
			}
			gameName := strings.TrimSpace(nameMatch[1])
			gameFolder := filepath.Join(saDir, "common", dirMatch[1])
			if info, err := os.Stat(gameFolder); err != nil || !info.IsDir() {
				continue
			}
			games = append(games, DiscoveredApp{
				Name:     gameName,
				Kind:     "folder",
				Value:    gameFolder,
				Category: "game",
			})
		}
	}
	sort.Slice(games, func(i, j int) bool { return strings.ToLower(games[i].Name) < strings.ToLower(games[j].Name) })
	return games
}
