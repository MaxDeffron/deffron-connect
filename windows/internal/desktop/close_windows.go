// Package desktop coordinates window visibility independently of VPN settings.
package desktop

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"myvpn/internal/service"
)

// The zero value always exits. Preferences come from the same WebView storage
// as the locale, so changing them never saves network settings or reconnects.
type Window struct {
	tray     service.Tray
	ctx      context.Context
	quitting atomic.Bool
	mu       sync.Mutex
	mode     string
	english  bool
}

func (w *Window) Start(ctx context.Context, title string, shutdown func()) {
	w.ctx = ctx
	w.tray.Title = title
	w.tray.OnOpen = w.Open
	w.tray.OnQuit = w.quit
	service.WatchWindowsShutdown(shutdown, &w.tray)
	runtime.EventsOn(ctx, "window:configure", func(args ...any) {
		if len(args) != 2 {
			return
		}
		mode, _ := args[0].(string)
		lang, _ := args[1].(string)
		w.mu.Lock()
		w.mode, w.english = mode, lang == "en"
		w.mu.Unlock()
	})
	runtime.EventsOn(ctx, "window:choice", func(args ...any) {
		if len(args) != 1 {
			return
		}
		switch args[0] {
		case "tray":
			w.hide()
		case "exit":
			w.quit()
		}
	})
}

func (w *Window) Open() {
	if w.quitting.Load() {
		return
	}
	runtime.Show(w.ctx)
	if runtime.WindowIsMinimised(w.ctx) {
		runtime.WindowUnminimise(w.ctx)
	}
	w.tray.Remove()
}

func (w *Window) hide() {
	w.mu.Lock()
	english := w.english
	w.mu.Unlock()
	if w.quitting.Load() {
		return
	}
	// A failed shell registration must never strand a hidden app.
	if !w.tray.Show(english) {
		runtime.EventsEmit(w.ctx, "window:ask", true)
		return
	}
	runtime.WindowHide(w.ctx)
}

func (w *Window) quit() {
	if w.quitting.CompareAndSwap(false, true) {
		runtime.Quit(w.ctx)
	}
}

func (w *Window) BeforeClose(ctx context.Context) bool {
	if w.quitting.Load() {
		return false
	}
	w.mu.Lock()
	mode := w.mode
	w.mu.Unlock()
	switch mode {
	case "tray":
		w.hide()
	case "ask":
		runtime.EventsEmit(ctx, "window:ask", false)
	default:
		return false
	}
	return true
}

func (w *Window) Stop() {
	w.quitting.Store(true)
	w.tray.Remove()
}

// BoundedShutdown joins desktop exit and WM_ENDSESSION under one deadline.
// If cleanup blocks, Windows may still end the process. The journal remains
// available on the next launch until the actual proxy restore succeeds.
func BoundedShutdown(timeout time.Duration, cleanup func(context.Context)) func() {
	return sync.OnceFunc(func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			cleanup(ctx)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	})
}
