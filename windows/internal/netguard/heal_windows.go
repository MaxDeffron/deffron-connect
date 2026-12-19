package netguard

// HealReport describes recovery of this installation's network changes.
type HealReport struct {
	Triggered bool     `json:"triggered"`
	DryRun    bool     `json:"dry_run"`
	Actions   []string `json:"actions"`
}

// Only the runner's live process and job handles prove ownership. Stale PIDs,
// image paths, adapter names and shared driver registrations do not. Services
// never open the desktop's journal or modify the interactive user's HKCU.
func StartupSelfHeal(store *JournalStore, _ string) HealReport {
	j, err := store.Load()
	if err != nil || j == nil || (!j.ProxyActive && !j.TunActive && !j.DPIActive) {
		return HealReport{}
	}
	return recoverChanges(store, j)
}

// The controller stops its runners before invoking EmergencyReset.
func EmergencyReset(store *JournalStore, _ string, dryRun bool) HealReport {
	if dryRun {
		return HealReport{Triggered: true, DryRun: true, Actions: []string{
			"[Dry-Run] Остановка дочерних процессов этого клиента",
			"[Dry-Run] Восстановление прокси, если настройки клиента не изменены",
		}}
	}
	j, err := store.Load()
	if err != nil || j == nil {
		return HealReport{Triggered: true}
	}
	return recoverChanges(store, j)
}

func recoverChanges(store *JournalStore, j *GuardJournal) HealReport {
	rep := HealReport{Triggered: true}
	if j.ProxyActive {
		changed, err := DisableSystemProxy(store, false)
		if err != nil {
			// Keep the recovery snapshot for the next attempt.
			rep.Actions = append(rep.Actions, "Не удалось восстановить прокси Windows. Журнал сохранён")
			return rep
		}
		if changed {
			rep.Actions = append(rep.Actions, "Восстановлены прежние настройки прокси Windows")
		}
	}
	if err := store.Clear(); err != nil {
		rep.Actions = append(rep.Actions, "Не удалось очистить журнал восстановления")
	} else if j.TunActive || j.DPIActive {
		rep.Actions = append(rep.Actions, "Очищены записи завершённого сеанса VPN")
	}
	return rep
}
