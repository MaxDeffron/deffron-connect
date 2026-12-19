package service

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The existing shutdown window owns the icon. No extra event loop or service
// is needed. Register the icon only while the main window is hidden.
type Tray struct {
	Title          string
	OnOpen, OnQuit func()

	mu              sync.Mutex
	data            notifyIconData
	active, english bool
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
}

func (t *Tray) notify(op uintptr) bool {
	ok, _, _ := shellNotifyIcon.Call(op, uintptr(unsafe.Pointer(&t.data)))
	return ok != 0
}

func (t *Tray) Show(english bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.english = english
	if t.active {
		return true
	}
	if t.data.window == 0 || t.data.icon == 0 || !t.notify(nimAdd) {
		return false
	}
	if !t.notify(nimSetVersion) {
		t.notify(nimDelete)
		return false
	}
	t.active = true
	return true
}

func (t *Tray) Remove() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active {
		t.notify(nimDelete)
		t.active = false
	}
}

func (t *Tray) taskbarRestart() {
	t.mu.Lock()
	active, english := t.active, t.english
	t.active = false
	t.mu.Unlock()
	if active && !t.Show(english) {
		go t.OnOpen()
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
