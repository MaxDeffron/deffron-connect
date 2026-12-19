package perapp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// DiscoveredApp представляет найденную игру или программу с понятным именем и иконкой.
type DiscoveredApp struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`     // "exe" | "folder"
	Value       string `json:"value"`    // путь к .exe или папке игры
	Category    string `json:"category"` // "game" | "running" | "installed"
	IconDataURL string `json:"icon_data_url,omitempty"`
}

var (
	vdfPathRe      = regexp.MustCompile(`"path"\s+"([^"]+)"`)
	acfNameRe      = regexp.MustCompile(`"name"\s+"([^"]+)"`)
	acfInstallRe   = regexp.MustCompile(`"installdir"\s+"([^"]+)"`)
	ignoredExeBase = map[string]bool{
		"svchost.exe": true, "conhost.exe": true, "dllhost.exe": true, "runtimebroker.exe": true,
		"searchhost.exe": true, "startmenuexperiencehost.exe": true, "shellexperiencehost.exe": true,
		"sihost.exe": true, "taskhostw.exe": true, "explorer.exe": true, "ctfmon.exe": true,
		"dwm.exe": true, "csrss.exe": true, "lsass.exe": true, "services.exe": true,
		"smss.exe": true, "wininit.exe": true, "winlogon.exe": true, "fontdrvhost.exe": true,
		"spoolsv.exe": true, "audiodg.exe": true, "wmiprvse.exe": true, "backgroundtaskhost.exe": true,
		"securityhealthservice.exe": true, "securityhealthsystray.exe": true, "msmpeng.exe": true,
		"crashpad_handler.exe": true, "unitycrashhandler64.exe": true, "steamwebhelper.exe": true,
		"steamservice.exe": true, "gameoverlayui.exe": true, "myvpn.exe": true,
		"deffronconnect.exe": true, "deffronvpn.exe": true,
		"myvpn-service.exe": true, "sing-box.exe": true, "winws.exe": true,
	}
)

// ScanSystemApps собирает удобный список игр Steam, запущенных программ и установленных приложений без системного мусора.
func ScanSystemApps() []DiscoveredApp {
	seenValues := make(map[string]bool)
	var result []DiscoveredApp

	addUnique := func(app DiscoveredApp) {
		key := strings.ToLower(filepath.Clean(app.Value))
		if key == "" || key == "." || seenValues[key] {
			return
		}
		seenValues[key] = true
		result = append(result, app)
	}

	// 1. Библиотеки Steam и Epic Games на всех дисках (Deadlock, Rocket League, CS2 и т.д. — сразу как папки!)
	for _, g := range append(scanSteamLibraries(), scanEpicGamesLibraries()...) {
		addUnique(g)
	}

	// 2. Запущенные пользовательские программы (с группировкой и FileDescription)
	for _, r := range scanRunningUserProcesses() {
		addUnique(r)
	}

	// 3. Установленные программы из реестра Uninstall
	for _, inst := range scanInstalledApps() {
		addUnique(inst)
	}

	return result
}

func scanSteamLibraries() []DiscoveredApp {
	var steamRoots []string
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Valve\Steam`, registry.QUERY_VALUE); err == nil {
		if sp, _, err := k.GetStringValue("SteamPath"); err == nil && sp != "" {
			steamRoots = append(steamRoots, filepath.Clean(sp))
		}
		k.Close()
	}

	var libDirs []string
	for _, root := range steamRoots {
		libDirs = append(libDirs, filepath.Join(root, "steamapps"))
		vdfBytes, err := os.ReadFile(filepath.Join(root, "steamapps", "libraryfolders.vdf"))
		if err == nil {
			for _, m := range vdfPathRe.FindAllStringSubmatch(string(vdfBytes), -1) {
				rawPath := strings.ReplaceAll(m[1], `\\`, `\`)
				libDirs = append(libDirs, filepath.Join(filepath.Clean(rawPath), "steamapps"))
			}
		}
	}

	var games []DiscoveredApp
	for _, saDir := range libDirs {
		manifests, err := filepath.Glob(filepath.Join(saDir, "appmanifest_*.acf"))
		if err != nil {
			continue
		}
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
			lowerName := strings.ToLower(gameName)
			if strings.Contains(lowerName, "redistributable") || strings.HasPrefix(lowerName, "proton ") || strings.Contains(lowerName, "steam linux runtime") {
				continue
			}
			gameFolder := filepath.Join(saDir, "common", dirMatch[1])
			if st, err := os.Stat(gameFolder); err != nil || !st.IsDir() {
				continue
			}

			iconPath := findRepresentativeExeInFolder(gameFolder)
			iconURL := ""
			if iconPath != "" {
				iconURL = ExtractIconDataURL(iconPath)
			}
			games = append(games, DiscoveredApp{
				Name:        gameName,
				Kind:        "folder",
				Value:       gameFolder,
				Category:    "game",
				IconDataURL: iconURL,
			})
		}
	}
	sort.Slice(games, func(i, j int) bool { return strings.ToLower(games[i].Name) < strings.ToLower(games[j].Name) })
	return games
}

func scanEpicGamesLibraries() []DiscoveredApp {
	progData := os.Getenv("PROGRAMDATA")
	if progData == "" {
		progData = `C:\ProgramData`
	}
	manifestDir := filepath.Join(progData, "Epic", "EpicGamesLauncher", "Data", "Manifests")
	items, err := filepath.Glob(filepath.Join(manifestDir, "*.item"))
	if err != nil || len(items) == 0 {
		return nil
	}
	var games []DiscoveredApp
	for _, itemPath := range items {
		b, err := os.ReadFile(itemPath)
		if err != nil {
			continue
		}
		var doc struct {
			DisplayName      string `json:"DisplayName"`
			InstallLocation  string `json:"InstallLocation"`
			LaunchExecutable string `json:"LaunchExecutable"`
		}
		if json.Unmarshal(b, &doc) != nil {
			continue
		}
		name := strings.TrimSpace(doc.DisplayName)
		loc := filepath.Clean(strings.TrimSpace(doc.InstallLocation))
		if name == "" || loc == "" || loc == "." {
			continue
		}
		if st, err := os.Stat(loc); err != nil || !st.IsDir() {
			continue
		}
		iconExe := ""
		if doc.LaunchExecutable != "" {
			cand := filepath.Join(loc, filepath.FromSlash(doc.LaunchExecutable))
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				iconExe = cand
			}
		}
		if iconExe == "" {
			iconExe = findRepresentativeExeInFolder(loc)
		}
		iconURL := ""
		if iconExe != "" {
			iconURL = ExtractIconDataURL(iconExe)
		}
		games = append(games, DiscoveredApp{
			Name:        name,
			Kind:        "folder",
			Value:       loc,
			Category:    "game",
			IconDataURL: iconURL,
		})
	}
	sort.Slice(games, func(i, j int) bool { return strings.ToLower(games[i].Name) < strings.ToLower(games[j].Name) })
	return games
}

func findRepresentativeExeInFolder(folder string) string {
	// Проверяем корень и подпапки типа Binaries\Win64 (Rocket League / UE3), game\bin\win64 (Source 2) и *\Binaries\Win64 (UE4/5)
	candidates, _ := filepath.Glob(filepath.Join(folder, "*.exe"))
	sub0, _ := filepath.Glob(filepath.Join(folder, "Binaries", "Win64", "*.exe"))
	sub1, _ := filepath.Glob(filepath.Join(folder, "game", "bin", "win64", "*.exe"))
	sub2, _ := filepath.Glob(filepath.Join(folder, "*", "Binaries", "Win64", "*.exe"))
	all := append(append(append(candidates, sub0...), sub1...), sub2...)
	for _, c := range all {
		base := strings.ToLower(filepath.Base(c))
		if !strings.Contains(base, "crash") && !strings.Contains(base, "unins") && !strings.Contains(base, "setup") {
			return c
		}
	}
	return ""
}

func scanRunningUserProcesses() []DiscoveredApp {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}

	seenExe := make(map[string]bool)
	var apps []DiscoveredApp

	for {
		exeBase := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if !ignoredExeBase[exeBase] {
			if fullPath := queryPidImagePath(pe.ProcessID); fullPath != "" && !isSystemPath(fullPath) {
				norm := strings.ToLower(filepath.Clean(fullPath))
				if !seenExe[norm] {
					seenExe[norm] = true
					title := ReadExeDisplayName(fullPath)
					apps = append(apps, DiscoveredApp{
						Name:        title,
						Kind:        "exe",
						Value:       fullPath,
						Category:    "running",
						IconDataURL: ExtractIconDataURL(fullPath),
					})
				}
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	sort.Slice(apps, func(i, j int) bool { return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name) })
	return apps
}

func scanInstalledApps() []DiscoveredApp {
	roots := []struct {
		hive registry.Key
		path string
	}{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	}

	var out []DiscoveredApp
	for _, r := range roots {
		k, err := registry.OpenKey(r.hive, r.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		subs, _ := k.ReadSubKeyNames(-1)
		for _, sub := range subs {
			if strings.HasPrefix(sub, "Steam App ") || strings.HasPrefix(sub, "{") && len(out) > 80 {
				continue
			}
			sk, err := registry.OpenKey(k, sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			dispName, _, _ := sk.GetStringValue("DisplayName")
			dispIcon, _, _ := sk.GetStringValue("DisplayIcon")
			sysComp, _, _ := sk.GetIntegerValue("SystemComponent")
			sk.Close()

			dispName = strings.TrimSpace(dispName)
			if dispName == "" || sysComp == 1 || isNoiseUninstallEntry(dispName) {
				continue
			}
			exePath := cleanDisplayIconExe(dispIcon)
			if exePath == "" || isSystemPath(exePath) {
				continue
			}
			if st, err := os.Stat(exePath); err != nil || st.IsDir() {
				continue
			}
			out = append(out, DiscoveredApp{
				Name:        dispName,
				Kind:        "exe",
				Value:       exePath,
				Category:    "installed",
				IconDataURL: ExtractIconDataURL(exePath),
			})
		}
		k.Close()
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func cleanDisplayIconExe(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndex(s, ","); idx != -1 {
		s = s[:idx]
	}
	s = strings.Trim(s, `" `)
	if !strings.HasSuffix(strings.ToLower(s), ".exe") {
		return ""
	}
	lowerBase := strings.ToLower(filepath.Base(s))
	if strings.Contains(lowerBase, "unins") || strings.Contains(lowerBase, "setup") {
		return ""
	}
	return filepath.Clean(s)
}

func isNoiseUninstallEntry(name string) bool {
	lower := strings.ToLower(name)
	noise := []string{"redistributable", "microsoft visual c++", "windows sdk", ".net ", "driver", "update for", "vulkan run time"}
	for _, n := range noise {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func isSystemPath(p string) bool {
	lower := strings.ToLower(filepath.Clean(p))
	winDir := strings.ToLower(os.Getenv("WINDIR"))
	if winDir == "" {
		winDir = `c:\windows`
	}
	return strings.HasPrefix(lower, winDir+`\`) ||
		strings.Contains(lower, `\windowsapps\microsoft.`) ||
		strings.Contains(lower, `\windows defender\`)
}

func queryPidImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
