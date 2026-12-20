package service

import (
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestTrayLifetime(t *testing.T) {
	var calls []uintptr
	var present bool
	opened := make(chan struct{}, 2)
	tray := &Tray{Title: "Tray test", OnOpen: func() { opened <- struct{}{} }}
	tray.send = func(op uintptr, d *notifyIconData) bool {
		if d.id != 1 || d.window != 42 || d.icon == 0 || d.version != 4 {
			t.Fatalf("wrong notification icon: %+v", d)
		}
		calls = append(calls, op)
		switch op {
		case nimAdd:
			if present {
				t.Fatal("duplicate icon")
			}
			present = true
		case nimDelete:
			present = false
		default:
			return present
		}
		return true
	}
	tray.SetEnglish(true)
	tray.bind(42, 0)
	if !present || !tray.english || !slices.Equal(calls, []uintptr{nimAdd, nimSetVersion}) {
		t.Fatalf("startup: %v", calls)
	}
	for _, event := range []uintptr{0x400, 0x401} {
		if !tray.Ensure() {
			t.Fatal("hide failed")
		}
		tray.event(42, 1<<16|event)
		select {
		case <-opened:
		case <-time.After(time.Second):
			t.Fatal("open failed")
		}
	}
	tray.SetEnglish(false)
	if !present || tray.english || slices.Contains(calls, nimDelete) {
		t.Fatalf("open or locale change removed icon: %v", calls)
	}
	// Simulate Explorer discarding its icons, then a duplicate taskbar event.
	present = false
	tray.taskbarRestart()
	tray.taskbarRestart()
	if !present {
		t.Fatal("icon not restored")
	}
	tray.Remove()
	tray.Remove()
	tray.taskbarRestart()
	if present || tray.Ensure() || !slices.Equal(calls, []uintptr{nimAdd, nimSetVersion, nimModify, nimModify, nimModify, nimAdd, nimSetVersion, nimModify, nimDelete}) {
		t.Fatalf("lifetime: %v", calls)
	}
}

func TestTrayFailureAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var unavailable, attempts, deletes int
		tray := &Tray{OnUnavailable: func() { unavailable++ }}
		tray.send = func(op uintptr, _ *notifyIconData) bool {
			switch op {
			case nimAdd:
				attempts++
				return attempts == 1 || attempts == 3
			case nimSetVersion:
				return attempts != 1
			case nimModify:
				return false
			case nimDelete:
				deletes++
			}
			return true
		}
		tray.bind(42, 0)
		if deletes != 1 || tray.active || tray.Ensure() {
			t.Fatal("failed registration allowed hiding")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !tray.active || attempts != 3 {
			t.Fatal("retry did not restore icon")
		}
		tray.taskbarRestart()
		synctest.Wait()
		if unavailable != 1 || tray.active {
			t.Fatal("lost icon was not reported")
		}
		tray.Remove()
		time.Sleep(time.Minute)
		if attempts != 4 {
			t.Fatal("icon came back during shutdown")
		}
	})
}

func TestTrayLateBindAfterShutdown(t *testing.T) {
	tray := &Tray{send: func(uintptr, *notifyIconData) bool { t.Fatal("shell called after exit"); return false }}
	tray.Remove()
	tray.bind(42, 0)
	if tray.Ensure() {
		t.Fatal("late registration succeeded")
	}
}

// Run only on an interactive Windows desktop. The test owns the invisible
// window and the temporary notification icon. It never opens the VPN.
func TestNativeTraySmoke(t *testing.T) {
	if os.Getenv("DEFFRON_TEST_NATIVE_TRAY") != "1" {
		t.Skip("requires an interactive Windows shell")
	}
	opened := make(chan struct{}, 1)
	tray := &Tray{Title: "Deffron Connect tray test", OnOpen: func() {
		select {
		case opened <- struct{}{}:
		default:
		}
	}, OnQuit: func() {}}
	WatchWindowsShutdown(func() {}, tray)
	defer tray.Remove()
	deadline := time.Now().Add(8 * time.Second)
	var hwnd uintptr
	for {
		tray.mu.Lock()
		active := tray.active
		hwnd = tray.data.window
		tray.mu.Unlock()
		if active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no icon after startup")
		}
		time.Sleep(40 * time.Millisecond)
	}
	for range 3 {
		if !tray.Ensure() {
			t.Fatal("could not confirm icon before hide")
		}
		if ok, _, err := postMessage.Call(hwnd, trayMessage, 0, 1<<16|0x400); ok == 0 {
			t.Fatal(err)
		}
		select {
		case <-opened:
		case <-time.After(2 * time.Second):
			t.Fatal("no notification callback")
		}
		tray.mu.Lock()
		stillPresent := tray.notify(nimModify)
		tray.mu.Unlock()
		if !stillPresent {
			t.Fatal("notification icon missing after activation")
		}
	}
	tray.Remove()
	tray.mu.Lock()
	defer tray.mu.Unlock()
	if tray.notify(nimModify) {
		t.Fatal("shell kept the icon after shutdown")
	}
}
