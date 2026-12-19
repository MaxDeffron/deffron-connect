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

	if j.ProxyActive {
		if changed, _ := DisableSystemProxy(store, false); changed {
			actions = append(actions, "Восстановлен системный прокси macOS (networksetup)")
		}
	}

	FlushDNSCache()
	actions = append(actions, "Обновлён системный кэш DNS macOS (mDNSResponder)")

	_ = store.Clear()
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
			"[Dry-Run] Отключение системного HTTP/HTTPS/SOCKS прокси во всех службах macOS (networksetup)",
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

	if changed, _ := DisableSystemProxy(store, true); changed {
		actions = append(actions, "Системный прокси macOS отключён на сетевых интерфейсах")
	} else {
		actions = append(actions, "Системный прокси уже был выключен")
	}

	FlushDNSCache()
	_ = store.Clear()
	actions = append(actions, "Кэш DNS macOS (mDNSResponder) сброшен, журнал защиты очищен")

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

// killOrphanedSingBox завершает ТОЛЬКО наш процесс sing-box по точному пути бинарника (не задевая чужие процессы).
func killOrphanedSingBox(exactPath string, recordedPID int) int {
	if runtime.GOOS == "windows" || exactPath == "" {
		return 0
	}
	cleanTarget := filepath.Clean(exactPath)
	out, err := exec.Command("/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return 0
	}

	killed := 0
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, pErr := strconv.Atoi(fields[0])
		if pErr != nil || pid <= 1 {
			continue
		}
		comm := strings.Join(fields[1:], " ")
		matched := filepath.Clean(comm) == cleanTarget || (recordedPID > 1 && pid == recordedPID && strings.HasSuffix(comm, "sing-box"))
		if matched {
			if p, findErr := os.FindProcess(pid); findErr == nil {
				_ = p.Signal(os.Interrupt)
				if p.Kill() == nil {
					killed++
				}
			}
		}
	}
	return killed
}
