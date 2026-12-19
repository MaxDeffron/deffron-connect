package netguard

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const nrptRegistryBase = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`

var (
	modDnsapi                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")
)

// HealReport содержит понятный отчёт о выполненных шагах восстановления сети.
type HealReport struct {
	Triggered bool     `json:"triggered"`
	DryRun    bool     `json:"dry_run"`
	Actions   []string `json:"actions"`
}

// StartupSelfHeal проверяет crash-журнал при старте интерактивного приложения.
// ВАЖНО: если журнал чист (приложение не падало с активным VPN), функция НЕ трогает ни одну настройку ОС!
func StartupSelfHeal(store *JournalStore, ourSingBoxExe string) HealReport {
	return startupSelfHealInternal(store, ourSingBoxExe, false)
}

// StartupSelfHealForService вызывается системной службой LocalSystem: очищает процессы/Wintun/WinDivert/NRPT,
// но НЕ стирает флаг ProxyActive (так как реестр HKCU пользователя недоступен из сессии LocalSystem — его откатит сам UI при входе пользователя).
func StartupSelfHealForService(store *JournalStore, ourSingBoxExe string) HealReport {
	return startupSelfHealInternal(store, ourSingBoxExe, true)
}

func startupSelfHealInternal(store *JournalStore, ourSingBoxExe string, isSystemService bool) HealReport {
	j, err := store.Load()
	if err != nil || j == nil || (!j.ProxyActive && !j.TunActive && !j.DPIActive) {
		return HealReport{Triggered: false}
	}
	if isSystemService && !j.TunActive && !j.DPIActive {
		return HealReport{Triggered: false}
	}

	var actions []string

	// 1. Проверяем и завершаем только наш осиротевший процесс sing-box.exe (строго по полному пути!)
	targetExe := ourSingBoxExe
	if targetExe == "" {
		targetExe = j.SingBoxExePath
	}
	if killed := killOrphanedExeByExactPath("sing-box.exe", targetExe, false); killed > 0 {
		actions = append(actions, fmt.Sprintf("Завершён зависший процесс sing-box.exe (%d шт.)", killed))
	}
	if j.DPIActive {
		winwsExe := j.WinwsExePath
		if winwsExe == "" && targetExe != "" {
			winwsExe = filepath.Join(filepath.Dir(targetExe), "zapret", "bin", "winws.exe")
		}
		if killed := killOrphanedExeByExactPath("winws.exe", winwsExe, false); killed > 0 {
			actions = append(actions, fmt.Sprintf("Завершён зависший процесс winws.exe (%d шт.)", killed))
		}
		if unloadWinDivertService() {
			actions = append(actions, "Выгружен остаточный ядерный драйвер WinDivert")
		}
	}

	// 2. Откатываем системный прокси HKCU, если он оставался включённым нами (только из интерактивной сессии пользователя!)
	if j.ProxyActive && !isSystemService {
		if changed, _ := DisableSystemProxy(store, false); changed {
			actions = append(actions, "Восстановлен системный прокси Windows после некорректного выхода")
		}
	}

	// 3. Удаляем осиротевший виртуальный адаптер myvpn-tun (если остался) и наши правила NRPT
	if removeOurWintunAdapter(filepath.Join(filepath.Dir(targetExe), "wintun.dll"), defaultTunName(j.TunInterfaceName)) {
		actions = append(actions, "Удалён остаточный виртуальный адаптер "+defaultTunName(j.TunInterfaceName))
	}
	if removed := cleanupOurNRPTPolicies(false); removed > 0 {
		actions = append(actions, fmt.Sprintf("Удалены остаточные правила NRPT (%d шт.)", removed))
	}
	flushWindowsDNSCache()
	actions = append(actions, "Очищен кэш DNS-резолвера Windows")

	if isSystemService && j.ProxyActive {
		j.TunActive = false
		j.DPIActive = false
		_ = store.Save(j)
	} else {
		_ = store.Clear()
	}
	return HealReport{
		Triggered: true,
		Actions:   actions,
	}
}

// EmergencyReset выполняет принудительный сброс всех сетевых хвостов нашего клиента по кнопке пользователя.
// При dryRun == true ничего в системе не меняет, а возвращает список планируемых действий.
func EmergencyReset(store *JournalStore, ourSingBoxExe string, dryRun bool) HealReport {
	var actions []string

	if dryRun {
		actions = append(actions,
			"[Dry-Run] Проверка и остановка дочерних процессов sing-box.exe и winws.exe",
			"[Dry-Run] Остановка и выгрузка ядерного драйвера WinDivert / WinDivert14",
			"[Dry-Run] Отключение системного прокси HKCU (ProxyEnable=0) + обновление WinINet",
			"[Dry-Run] Очистка правил NRPT с префиксом MyVPN-*",
			"[Dry-Run] Сброс системного DNS-кэша (DnsFlushResolverCache) и очистка журнала состояния",
		)
		return HealReport{Triggered: true, DryRun: true, Actions: actions}
	}

	if killed := killOrphanedExeByExactPath("sing-box.exe", ourSingBoxExe, false); killed > 0 {
		actions = append(actions, fmt.Sprintf("Остановлен процесс ядра (%d шт.)", killed))
	} else {
		actions = append(actions, "Зависших процессов нашего ядра не обнаружено")
	}

	ourWinwsExe := filepath.Join(filepath.Dir(ourSingBoxExe), "zapret", "bin", "winws.exe")
	if killed := killOrphanedExeByExactPath("winws.exe", ourWinwsExe, false); killed > 0 {
		actions = append(actions, fmt.Sprintf("Остановлен процесс DPI winws.exe (%d шт.)", killed))
	}
	if unloadWinDivertService() {
		actions = append(actions, "Драйвер WinDivert остановлен и выгружен из ядра")
	}

	if changed, _ := DisableSystemProxy(store, true); changed {
		actions = append(actions, "Системный прокси Windows отключён и обновлён")
	} else {
		actions = append(actions, "Системный прокси уже был выключен")
	}

	if removeOurWintunAdapter(filepath.Join(filepath.Dir(ourSingBoxExe), "wintun.dll"), "myvpn-tun") {
		actions = append(actions, "Удалён виртуальный адаптер myvpn-tun")
	}

	if removed := cleanupOurNRPTPolicies(false); removed > 0 {
		actions = append(actions, fmt.Sprintf("Удалено правил NRPT MyVPN: %d", removed))
	}

	flushWindowsDNSCache()
	_ = store.Clear()
	actions = append(actions, "Кэш DNS Windows сброшен, журнал защиты очищен")

	return HealReport{
		Triggered: true,
		DryRun:    false,
		Actions:   actions,
	}
}

func defaultTunName(name string) string {
	if strings.TrimSpace(name) == "" {
		return "myvpn-tun"
	}
	return name
}

// removeOurWintunAdapter удаляет ТОЛЬКО наш именованный адаптер ("myvpn-tun"), не трогая сам драйвер Wintun и чужие VPN!
func removeOurWintunAdapter(wintunDllPath, adapterName string) bool {
	if adapterName == "" {
		return false
	}
	dll, err := windows.LoadDLL(wintunDllPath)
	if err != nil {
		return false
	}
	defer dll.Release()

	openProc, err := dll.FindProc("WintunOpenAdapter")
	if err != nil {
		return false
	}
	closeProc, err := dll.FindProc("WintunCloseAdapter")
	if err != nil {
		return false
	}
	namePtr, err := windows.UTF16PtrFromString(adapterName)
	if err != nil {
		return false
	}
	handle, _, _ := openProc.Call(uintptr(unsafe.Pointer(namePtr)))
	if handle == 0 {
		return false
	}
	_, _, _ = closeProc.Call(handle)
	return true
}

func flushWindowsDNSCache() {
	_, _, _ = procDnsFlushResolverCache.Call()
}

func cleanupOurNRPTPolicies(dryRun bool) int {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptRegistryBase, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer key.Close()

	subkeys, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return 0
	}
	removed := 0
	for _, sub := range subkeys {
		if strings.HasPrefix(sub, "MyVPN-") {
			if !dryRun {
				if registry.DeleteKey(key, sub) == nil {
					removed++
				}
			} else {
				removed++
			}
		}
	}
	return removed
}

// killOrphanedExeByExactPath завершает ТОЛЬКО бинарник по нашему точному пути (никогда не заденет чужие программы!).
func killOrphanedExeByExactPath(expectedBaseName, exactPath string, dryRun bool) int {
	if exactPath == "" {
		return 0
	}
	cleanTarget := strings.ToLower(filepath.Clean(exactPath))

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return 0
	}

	killed := 0
	for {
		exeName := windows.UTF16ToString(pe.ExeFile[:])
		if strings.EqualFold(exeName, expectedBaseName) {
			if fullPath := queryProcessPath(pe.ProcessID); strings.ToLower(filepath.Clean(fullPath)) == cleanTarget {
				if !dryRun {
					if h, openErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pe.ProcessID); openErr == nil {
						if windows.TerminateProcess(h, 0) == nil {
							killed++
						}
						_ = windows.CloseHandle(h)
					}
				} else {
					killed++
				}
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return killed
}

func unloadWinDivertService() bool {
	unloaded := false
	runHidden := func(args ...string) error {
		c := exec.Command("sc.exe", args...)
		c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000, HideWindow: true}
		return c.Run()
	}
	for _, drv := range []string{"WinDivert", "WinDivert14"} {
		if runHidden("query", drv) == nil {
			_ = runHidden("stop", drv)
			_ = runHidden("delete", drv)
			unloaded = true
		}
	}
	return unloaded
}

func queryProcessPath(pid uint32) string {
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
