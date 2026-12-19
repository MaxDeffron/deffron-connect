package netguard

import (
	"path/filepath"
	"testing"
)

func TestCleanStartupDoesNotTriggerSelfHeal(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	rep := StartupSelfHeal(store, filepath.Join(t.TempDir(), "sing-box.exe"))
	if rep.Triggered {
		t.Fatal("при пустом журнале StartupSelfHeal не должен срабатывать и трогать систему")
	}
}

func TestJournalPersistenceAndDryRunEmergencyReset(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	err := store.Save(&GuardJournal{
		ProxyActive:     true,
		OurProxyAddress: "127.0.0.1:20808",
		TunActive:       true,
	})
	if err != nil {
		t.Fatalf("ошибка сохранения журнала: %v", err)
	}

	loaded, err := store.Load()
	if err != nil || !loaded.ProxyActive || !loaded.TunActive {
		t.Fatalf("журнал прочитан некорректно: %+v, err=%v", loaded, err)
	}

	// Проверяем безопасный Dry-Run сброса сети (без изменения живой ОС!)
	dryRep := EmergencyReset(store, filepath.Join(t.TempDir(), "sing-box.exe"), true)
	if !dryRep.Triggered || !dryRep.DryRun || len(dryRep.Actions) == 0 {
		t.Fatalf("неожиданный отчёт Dry-Run: %+v", dryRep)
	}
}
