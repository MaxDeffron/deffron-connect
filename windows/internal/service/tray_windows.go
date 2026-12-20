package service

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The hidden shutdown window owns one icon for the desktop lifetime.
// Showing or hiding the main window never changes the icon's identity.
type Tray struct {
	Title                         string
	OnOpen, OnQuit, OnUnavailable func()

	mu                      sync.Mutex
	data                    notifyIconData
	active, english, closed bool
	retry                   *time.Timer
	send                    func(uintptr, *notifyIconData) bool
}

type notifyIconData struct {
	size               uint32
	window             uintptr
	id, flags, message uint32
	icon               uintptr
	tip                [128]uint16
	state, stateMask   uint32
	info               [256]uint16
	version            uint32
	infoTitle          [64]uint16
	infoFlags          uint32
	guid               windows.GUID
	balloonIcon        uintptr
}

const (
	trayMessage   = 0x8000 + 37 // WM_APP
	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetVersion = 4
	menuShow      = 1
	menuQuit      = 2
)

var (
	shellNotifyIcon = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")
	loadImage       = modUser32.NewProc("LoadImageW")
	createPopup     = modUser32.NewProc("CreatePopupMenu")
	appendMenu      = modUser32.NewProc("AppendMenuW")
	destroyMenu     = modUser32.NewProc("DestroyMenu")
	trackPopup      = modUser32.NewProc("TrackPopupMenu")
	setForeground   = modUser32.NewProc("SetForegroundWindow")
	postMessage     = modUser32.NewProc("PostMessageW")
	getCursorPos    = modUser32.NewProc("GetCursorPos")
)

func (t *Tray) bind(hwnd, instance uintptr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Resource 3 is the RT_GROUP_ICON created by cmd/gen-syso. LR_SHARED
	// keeps ownership with Windows. Development builds have no resources.
	icon, _, _ := loadImage.Call(instance, 3, 1, 16, 16, 0x8000)
	if icon == 0 {
		icon, _, _ = loadImage.Call(0, 32512, 1, 16, 16, 0x8000)
	}
	t.data = notifyIconData{size: uint32(unsafe.Sizeof(notifyIconData{})), window: hwnd, id: 1, flags: 0x87, message: trayMessage, icon: icon, version: 4}
	caption, _ := windows.UTF16FromString(t.Title)
	copy(t.data.tip[:127], caption)
	t.registerLocked(4)
}

func (t *Tray) notify(op uintptr) bool {
	if t.send != nil {
		return t.send(op, &t.data)
	}
	ok, _, _ := shellNotifyIcon.Call(op, uintptr(unsafe.Pointer(&t.data)))
	return ok != 0
}

// SetEnglish also works before the shell window has finished starting.
func (t *Tray) SetEnglish(english bool) {
	t.mu.Lock()
	t.english = english
	t.mu.Unlock()
}

// Confirm the icon still exists before hiding the only visible window.
func (t *Tray) Ensure() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.refreshLocked()
}

func (t *Tray) refreshLocked() bool {
	if t.active && t.notify(nimModify) {
		return true
	}
	t.active = false
	return t.registerLocked(4)
}

func (t *Tray) registerLocked(retries int) bool {
	if t.closed || t.data.window == 0 || t.data.icon == 0 {
		return false
	}
	if t.active {
		return true
	}
	if t.notify(nimAdd) {
		if t.notify(nimSetVersion) {
			t.active = true
			return true
		}
		t.notify(nimDelete)
	}
	// Explorer may still be initializing at sign-in or after a restart.
	// Only one bounded retry chain can run, with no background polling.
	if retries > 0 && t.retry == nil {
		t.retry = time.AfterFunc(time.Second, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.retry = nil
			t.registerLocked(retries - 1)
		})
	}
	return false
}

func (t *Tray) Remove() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	if t.retry != nil {
		t.retry.Stop()
		t.retry = nil
	}
	if t.active {
		t.notify(nimDelete)
		t.active = false
	}
}

func (t *Tray) taskbarRestart() {
	if !t.Ensure() && t.OnUnavailable != nil {
		go t.OnUnavailable()
	}
}

func (t *Tray) event(hwnd, arg uintptr) {
	t.mu.Lock()
	active, english := t.active, t.english
	t.mu.Unlock()
	if !active || arg>>16 != 1 {
		return
	}
	switch uint16(arg) {
	case 0x400, 0x401, 0x202: // NIN_SELECT, NIN_KEYSELECT, WM_LBUTTONUP
		go t.OnOpen()
	case 0x7b: // WM_CONTEXTMENU
		switch popup(hwnd, english) {
		case menuShow:
			go t.OnOpen()
		case menuQuit:
			go t.OnQuit()
		}
	}
}

func popup(hwnd uintptr, english bool) uintptr {
	menu, _, _ := createPopup.Call()
	if menu == 0 {
		return menuShow
	}
	defer destroyMenu.Call(menu)
	show, quit := "Открыть", "Выйти"
	if english {
		show, quit = "Open", "Quit"
	}
	for i, label := range []string{show, quit} {
		s, _ := windows.UTF16PtrFromString(label)
		if ok, _, _ := appendMenu.Call(menu, 0, uintptr(i+1), uintptr(unsafe.Pointer(s))); ok == 0 {
			return menuShow
		}
	}
	var pos struct{ x, y int32 }
	getCursorPos.Call(uintptr(unsafe.Pointer(&pos)))
	setForeground.Call(hwnd)
	// TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON
	selected, _, _ := trackPopup.Call(menu, 0x182, uintptr(pos.x), uintptr(pos.y), 0, hwnd, 0)
	postMessage.Call(hwnd, 0, 0, 0)
	return selected
}
