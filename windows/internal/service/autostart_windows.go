package service

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	winRunRegPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	winRunValName = "DeffronConnect"

	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmClose           = 0x0010
)

var (
	modUser32            = windows.NewLazySystemDLL("user32.dll")
	modKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW  = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW   = modUser32.NewProc("DefWindowProcW")
	procGetMessageW      = modUser32.NewProc("GetMessageW")
	procTranslateMessage = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW = modUser32.NewProc("DispatchMessageW")
	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type winMsg struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

type startupKey interface {
	GetStringValue(string) (string, uint32, error)
	SetStringValue(string, string) error
	DeleteValue(string) error
}

func SyncAppAutostartRegistry(enabled bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, winRunRegPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return setStartup(k, exe, enabled)
}

func setStartup(k startupKey, exe string, enabled bool) error {
	expected := `"` + exe + `"`
	cmd, kind, err := k.GetStringValue(winRunValName)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		if enabled {
			return k.SetStringValue(winRunValName, expected)
		}
		return nil
	case err != nil:
		return err
	case kind != registry.SZ || !strings.EqualFold(cmd, expected):
		return errors.New("запись автозапуска принадлежит другой установке")
	case !enabled:
		return k.DeleteValue(winRunValName)
	default:
		return nil
	}
}

func sessionMessage(msg uint32, wParam uintptr, shutdown func()) (uintptr, bool) {
	switch msg {
	case wmQueryEndSession:
		// Windows may cancel this request after querying other applications.
		return 1, true
	case wmEndSession:
		if wParam != 0 {
			shutdown()
		}
		return 0, true
	default:
		return 0, false
	}
}

// WatchWindowsShutdown runs the bounded application shutdown on confirmation.
func WatchWindowsShutdown(onShutdown func(), tray *Tray) {
	if onShutdown == nil {
		return
	}
	var once sync.Once
	runCleanup := func() {
		once.Do(onShutdown)
	}

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		clsName, _ := syscall.UTF16PtrFromString("DeffronConnectShutdownGuardWnd")

		taskbarName, _ := windows.UTF16PtrFromString("TaskbarCreated")
		taskbarCreated, _, _ := modUser32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(taskbarName)))
		wndProc := syscall.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
			if taskbarCreated != 0 && uintptr(msg) == taskbarCreated {
				tray.taskbarRestart()
				return 0
			}
			switch msg {
			case trayMessage:
				tray.event(hwnd, lParam)
				return 0
			case wmClose:
				// This is a message window, not the desktop's close button.
				return 0
			}
			if result, handled := sessionMessage(msg, wParam, runCleanup); handled {
				return result
			}
			ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
			return ret
		})

		wc := wndClassExW{
			lpfnWndProc:   wndProc,
			hInstance:     windows.Handle(hInst),
			lpszClassName: clsName,
		}
		wc.cbSize = uint32(unsafe.Sizeof(wc))
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		// Важно: parent = 0 (top-level invisible window), т.к. Windows шлёт WM_QUERYENDSESSION только top-level окнам!
		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(clsName)),
			uintptr(unsafe.Pointer(clsName)),
			0,
			0, 0, 0, 0,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}

		tray.bind(hwnd, hInst)
		var m winMsg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
}
