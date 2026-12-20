package netguard

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

type fakeProxy struct {
	proxyState
	fail   string
	writes int
}

func (k *fakeProxy) GetStringValue(name string) (string, uint32, error) {
	value, bit := k.Server, missingServer
	if name == "ProxyOverride" {
		value, bit = k.Override, missingOverride
	}
	if k.Missing&bit != 0 {
		return "", 0, registry.ErrNotExist
	}
	return value, registry.SZ, nil
}
func (k *fakeProxy) GetIntegerValue(string) (uint64, uint32, error) {
	if k.Missing&missingEnable != 0 {
		return 0, 0, registry.ErrNotExist
	}
	return uint64(k.Enabled), registry.DWORD, nil
}
func (k *fakeProxy) SetStringValue(name, value string) error {
	if name == k.fail {
		return os.ErrPermission
	}
	k.writes++
	if name == "ProxyOverride" {
		k.Override = value
		k.Missing &^= missingOverride
	} else {
		k.Server = value
		k.Missing &^= missingServer
	}
	return nil
}
func (k *fakeProxy) SetDWordValue(name string, value uint32) error {
	if name == k.fail {
		return os.ErrPermission
	}
	k.writes++
	k.Enabled = value
	k.Missing &^= missingEnable
	return nil
}
func (k *fakeProxy) DeleteValue(name string) error {
	if name == k.fail {
		return os.ErrPermission
	}
	k.writes++
	switch name {
	case "ProxyServer":
		k.Server = ""
		k.Missing |= missingServer
	case "ProxyOverride":
		k.Override = ""
		k.Missing |= missingOverride
	case "ProxyEnable":
		k.Enabled = 0
		k.Missing |= missingEnable
	}
	return nil
}

var activeProxy = proxyState{Enabled: 1, Server: "127.0.0.1:21234", Override: "localhost;*.example.test"}

func TestProxyRestorePreservesForeignEdits(t *testing.T) {
	for name, edit := range map[string]func(*fakeProxy){
		"address":  func(k *fakeProxy) { k.Server = "127.0.0.1:3333" },
		"override": func(k *fakeProxy) { k.Override = "example.test" },
		"enabled":  func(k *fakeProxy) { k.Enabled = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			store := NewJournalStore(t.TempDir())
			k := &fakeProxy{}
			if err := applyProxy(store, k, activeProxy); err != nil {
				t.Fatal(err)
			}
			edit(k)
			before := *k
			j, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			if changed, err := restoreProxy(store, j, k); changed || err != nil || *k != before {
				t.Fatalf("foreign proxy was touched: %+v, %v", k, err)
			}
			if _, err := store.Load(); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("stale snapshot retained")
			}
		})
	}
}

func TestProxyRollbackAndRetry(t *testing.T) {
	for _, prev := range []proxyState{
		{Missing: missingServer | missingEnable | missingOverride},
		{Server: "saved.example.test:8080", Override: "old-bypass"},
		{Enabled: 1, Server: "127.0.0.1:21234", Override: "old-bypass"},
		{Enabled: 1, Server: "other.example.test:8888", Override: "old-bypass"},
	} {
		store := NewJournalStore(t.TempDir())
		k := &fakeProxy{proxyState: prev}
		if err := applyProxy(store, k, activeProxy); err != nil {
			t.Fatal(err)
		}
		next := activeProxy
		next.Server = "127.0.0.1:21235"
		if err := applyProxy(store, k, next); err != nil {
			t.Fatal(err)
		}
		j, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		k.fail = "ProxyOverride"
		if _, err := restoreProxy(store, j, k); err == nil {
			t.Fatal("failed restore reported success")
		}
		j, err = store.Load()
		if err != nil || !j.ProxyActive {
			t.Fatal("lost recovery snapshot")
		}
		k.fail = ""
		if changed, err := restoreProxy(store, j, k); !changed || err != nil || k.proxyState != prev {
			t.Fatalf("restore failed, got %+v want %+v: %v", k.proxyState, prev, err)
		}
	}
}

func TestFailedProxyEnableRollsBackPartialWrites(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	prev := proxyState{Enabled: 1, Server: "proxy.example.test:8080", Override: "before"}
	k := &fakeProxy{proxyState: prev, fail: "ProxyOverride"}
	if err := applyProxy(store, k, activeProxy); err == nil || k.proxyState != prev {
		t.Fatalf("partial failure was not rolled back: %+v err=%v", k.proxyState, err)
	}
}

func TestRecoveryDoesNotTrustStaleProcessesOrPaths(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	if err := store.Save(&GuardJournal{TunActive: true, DPIActive: true, SingBoxPID: 12345,
		SingBoxExePath: "synthetic.exe", WinwsExePath: "unrelated.exe", TunInterfaceName: "other"}); err != nil {
		t.Fatal(err)
	}
	if rep := EmergencyReset(store, "", false); !rep.Triggered || len(rep.Actions) != 1 {
		t.Fatalf("unexpected cleanup: %+v", rep)
	}
	if changed, err := DisableSystemProxy(store, true); changed || err != nil {
		t.Fatal("force reset without a journal must do nothing")
	}
}
