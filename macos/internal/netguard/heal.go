package netguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// HealReport содержит понятный отчёт о выполненных шагах восстановления сети macOS.
type HealReport struct {
	Triggered bool     `json:"triggered"`
	DryRun    bool     `json:"dry_run"`
	Actions   []string `json:"actions"`
}

// StartupSelfHeal проверяет crash-журнал при старте приложения/демона.
// ВАЖНО: если журнал чист (клиент не падал с активным VPN), функция НЕ трогает ни одну настройку macOS!
func StartupSelfHeal(store *JournalStore, ourSingBoxBin string) HealReport {
	j, err := store.Load()
	if err != nil || j == nil || (!j.ProxyActive && !j.TunActive) {
		return HealReport{Triggered: false}
	}

	var actions []string
	targetBin := ourSingBoxBin
	if targetBin == "" {
		targetBin = j.SingBoxExePath
	}

	if killed := killOrphanedSingBox(targetBin, j.SingBoxPID); killed > 0 {
		actions = append(actions, fmt.Sprintf("Завершён зависший процесс sing-box (%d шт.)", killed))
	}

	var proxyErr error
	if j.ProxyActive {
		var changed bool
		changed, proxyErr = DisableSystemProxy(store, false)
		if proxyErr != nil {
			actions = append(actions, "Не удалось восстановить прокси macOS, журнал сохранён")
		} else if changed {
			actions = append(actions, "Восстановлен системный прокси macOS (networksetup)")
		}
	}

	FlushDNSCache()
	actions = append(actions, "Обновлён системный кэш DNS macOS (mDNSResponder)")

	if proxyErr == nil {
		_ = store.Clear()
	}
	return HealReport{
		Triggered: true,
		Actions:   actions,
	}
}

// EmergencyReset выполняет принудительный сброс всех сетевых хвостов нашего клиента по кнопке пользователя.
func EmergencyReset(store *JournalStore, ourSingBoxBin string, dryRun bool) HealReport {
	var actions []string

	if dryRun {
		actions = append(actions,
			"[Dry-Run] Проверка и остановка дочернего процесса sing-box (освобождение интерфейса utun)",
			"[Dry-Run] Восстановление изменённых клиентом настроек прокси macOS (networksetup)",
			"[Dry-Run] Сброс системного DNS-кэша (dscacheutil -flushcache + killall -HUP mDNSResponder)",
		)
		return HealReport{Triggered: true, DryRun: true, Actions: actions}
	}

	var recordedPID int
	if j, err := store.Load(); err == nil && j != nil {
		recordedPID = j.SingBoxPID
	}

	if killed := killOrphanedSingBox(ourSingBoxBin, recordedPID); killed > 0 {
		actions = append(actions, fmt.Sprintf("Остановлен процесс ядра sing-box (%d шт.)", killed))
	} else {
		actions = append(actions, "Зависших процессов нашего ядра не обнаружено")
	}

	changed, proxyErr := DisableSystemProxy(store, false)
	if proxyErr != nil {
		actions = append(actions, "Не удалось восстановить прокси macOS, журнал сохранён")
	} else {
		if changed {
			actions = append(actions, "Восстановлены настройки системного прокси macOS")
		}
		_ = store.Clear()
	}

	FlushDNSCache()
	actions = append(actions, "Кэш DNS macOS (mDNSResponder) сброшен")

	return HealReport{
		Triggered: true,
		DryRun:    false,
		Actions:   actions,
	}
}

// FlushDNSCache сбрасывает системный DNS-резолвер macOS (dscacheutil + сигнал HUP для mDNSResponder).
func FlushDNSCache() {
	if runtime.GOOS != "darwin" {
		return
	}
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

// A path alone may match another active process. A stale PID alone can be reused.
func killOrphanedSingBox(exactPath string, recordedPID int) int {
	if runtime.GOOS != "darwin" || !filepath.IsAbs(exactPath) || recordedPID <= 1 {
		return 0
	}
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(recordedPID), "-o", "comm=").Output()
	if err != nil || filepath.Clean(strings.TrimSpace(string(out))) != filepath.Clean(exactPath) {
		return 0
	}
	p, err := os.FindProcess(recordedPID)
	if err != nil || p.Kill() != nil {
		return 0
	}
	return 1
}
