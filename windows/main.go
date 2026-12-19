package main

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
	winapi "golang.org/x/sys/windows"

	"myvpn/internal/app"
	"myvpn/internal/desktop"
)

//go:embed all:frontend/dist
var embeddedDist embed.FS

func brandWindowSpec() (string, *options.RGBA) {
	return "Deffron Connect", &options.RGBA{R: 16, G: 17, B: 20, A: 255}
}

func resolveRootDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if _, err := os.Stat(filepath.Join(dir, "bin", "sing-box.exe")); err == nil {
		return dir
	}
	parent := filepath.Dir(dir)
	if _, err := os.Stat(filepath.Join(parent, "bin", "sing-box.exe")); err == nil {
		return parent
	}
	return dir
}

func openController() *app.Controller {
	ctrl, err := app.NewController(resolveRootDir())
	if err != nil {
		title, _ := brandWindowSpec()
		message, _ := winapi.UTF16PtrFromString("Cannot open settings. Check data\\app-state.json and folder permissions. Existing data was preserved.\n\nНе удалось открыть настройки. Проверьте data\\app-state.json и права на папку. Исходные данные сохранены.")
		caption, _ := winapi.UTF16PtrFromString(title)
		_, _ = winapi.MessageBox(0, message, caption, winapi.MB_ICONERROR)
		os.Exit(1)
	}

	return ctrl
}

func main() {
	var window desktop.Window
	var wailsCtx context.Context
	var ctrl *app.Controller
	ready := make(chan struct{})
	shutdown := desktop.BoundedShutdown(3*time.Second, func(ctx context.Context) {
		window.Stop()
		ctrl.ShutdownApp(ctx)
	})
	copyClipboard := func(text string) error {
		if wailsCtx == nil {
			return nil
		}
		return wailsRuntime.ClipboardSetText(wailsCtx, text)
	}

	dialogs := &app.NativeDialogs{
		PickExe: func(lang string) (string, error) {
			if wailsCtx == nil {
				return "", nil
			}
			title, filter := "Выберите приложение (.exe)", "Приложения Windows (*.exe)"
			if lang == "en" {
				title, filter = "Choose an application (.exe)", "Windows applications (*.exe)"
			}
			return wailsRuntime.OpenFileDialog(wailsCtx, wailsRuntime.OpenDialogOptions{
				Title: title,
				Filters: []wailsRuntime.FileFilter{
					{DisplayName: filter, Pattern: "*.exe"},
				},
			})
		},
		PickFolder: func(lang string) (string, error) {
			if wailsCtx == nil {
				return "", nil
			}
			title := "Выберите папку приложения"
			if lang == "en" {
				title = "Choose an application folder"
			}
			return wailsRuntime.OpenDirectoryDialog(wailsCtx, wailsRuntime.OpenDialogOptions{
				Title: title,
			})
		},
	}

	subAssets, err := fs.Sub(embeddedDist, "frontend/dist")
	if err != nil {
		os.Exit(1)
	}

	winTitle, winBG := brandWindowSpec()

	err = wails.Run(&options.App{
		Title:            winTitle,
		Width:            1040,
		Height:           700,
		MinWidth:         900,
		MinHeight:        600,
		BackgroundColour: winBG,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "deffron-connect-windows-single-instance-v2",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				select {
				case <-ready:
					window.Open()
				default: // The initial window is still opening.
				}
			},
		},
		AssetServer: &assetserver.Options{
			Assets: subAssets,
			Middleware: func(next http.Handler) http.Handler {
				// Startup runs asynchronously after Wails claims the single-instance
				// lock. An extra launch must never open settings or run self-heal.
				api := sync.OnceValue(func() http.Handler {
					<-ready
					return app.NewAPIMiddleware(ctrl, copyClipboard, dialogs)(next)
				})
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					api().ServeHTTP(w, r)
				})
			},
		},
		OnStartup: func(ctx context.Context) {
			wailsCtx = ctx
			ctrl = openController()
			window.Start(ctx, winTitle, shutdown)
			close(ready)
		},
		OnBeforeClose: window.BeforeClose,
		OnShutdown: func(ctx context.Context) {
			<-ready
			shutdown()
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.Dark,
		},
	})
	if err != nil {
		os.Exit(1)
	}
}
