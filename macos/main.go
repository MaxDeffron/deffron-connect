package main

import (
	"context"
	"embed"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"myvpn/internal/app"
)

//go:embed all:frontend/dist
var embeddedDist embed.FS

var appVersion = "1.2.0"

func windowBrand() (string, *options.RGBA) {
	return "Deffron Connect", &options.RGBA{R: 16, G: 17, B: 20, A: 255}
}

// resolveAppPaths определяет папку бинарников (binDir) и папку данных (dataDir).
// При запуске из подписанного macOS-бандла MyVPN.app/Contents/MacOS/MyVPN:
// - binDir указывает на MyVPN.app/Contents/Resources/bin (read-only, не ломает codesign на Apple Silicon M1–M4);
// - dataDir указывает на ~/Library/Application Support/MyVPN/data.
// При запуске из портативной/dev папки использует локальные ./bin и ./data.
func resolveAppPaths() (binDir, dataDir string) {
	exe, err := os.Executable()
	if err != nil {
		return "bin", "data"
	}
	dir := filepath.Dir(exe)

	// 1. Запуск изнутри бандла MyVPN.app/Contents/MacOS/MyVPN
	if strings.Contains(filepath.ToSlash(dir), ".app/Contents/MacOS") {
		contentsDir := filepath.Dir(dir)
		resBin := filepath.Join(contentsDir, "Resources", "bin")
		home, _ := os.UserHomeDir()
		if home != "" {
			userData := filepath.Join(home, "Library", "Application Support", "MyVPN", "data")
			return resBin, userData
		}
		return resBin, filepath.Join(contentsDir, "Resources", "data")
	}

	// 2. Портативный / dev запуск
	if _, err := os.Stat(filepath.Join(dir, "bin")); err == nil {
		return filepath.Join(dir, "bin"), filepath.Join(dir, "data")
	}
	parent := filepath.Dir(dir)
	if _, err := os.Stat(filepath.Join(parent, "bin")); err == nil {
		return filepath.Join(parent, "bin"), filepath.Join(parent, "data")
	}
	return filepath.Join(dir, "bin"), filepath.Join(dir, "data")
}

func main() {
	title, background := windowBrand()
	binDir, dataDir := resolveAppPaths()
	ctrl, err := app.NewControllerWithPaths(binDir, dataDir)
	if err != nil {
		_ = exec.Command("/usr/bin/osascript", "-e", `display alert "`+title+`" message "Cannot open settings. Check app-state.json and folder permissions. Existing data was preserved.

Не удалось открыть настройки. Проверьте app-state.json и права на папку. Исходные данные сохранены." as critical`).Run()
		os.Exit(1)
	}

	var wailsCtx context.Context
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
			// На macOS .app бандл можно выбрать как приложение в /Applications
			title, filter := "Выберите приложение macOS (.app)", "Приложения macOS (*.app)"
			if lang == "en" {
				title, filter = "Choose a macOS app (.app)", "macOS applications (*.app)"
			}
			return wailsRuntime.OpenFileDialog(wailsCtx, wailsRuntime.OpenDialogOptions{
				Title:            title,
				DefaultDirectory: "/Applications",
				Filters: []wailsRuntime.FileFilter{
					{DisplayName: filter, Pattern: "*.app"},
				},
			})
		},
		PickFolder: func(lang string) (string, error) {
			if wailsCtx == nil {
				return "", nil
			}
			title := "Выберите приложение (.app) или папку"
			if lang == "en" {
				title = "Choose an app (.app) or folder"
			}
			return wailsRuntime.OpenDirectoryDialog(wailsCtx, wailsRuntime.OpenDialogOptions{
				Title:            title,
				DefaultDirectory: "/Applications",
			})
		},
	}

	subAssets, err := fs.Sub(embeddedDist, "frontend/dist")
	if err != nil {
		os.Exit(1)
	}

	err = wails.Run(&options.App{
		Title:            title,
		Width:            1040,
		Height:           700,
		MinWidth:         900,
		MinHeight:        600,
		BackgroundColour: background,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "myvpn-macos-client-single-instance-v1",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				if wailsCtx != nil {
					wailsRuntime.WindowUnminimise(wailsCtx)
					wailsRuntime.Show(wailsCtx)
				}
			},
		},
		AssetServer: &assetserver.Options{
			Assets:     subAssets,
			Middleware: app.NewAPIMiddleware(ctrl, copyClipboard, dialogs),
		},
		OnStartup: func(ctx context.Context) {
			wailsCtx = ctx
		},
		OnShutdown: func(ctx context.Context) {
			// При полном выходе (Cmd+Q) останавливаем туннель, откатываем системный прокси и (если выключен автозапуск демона) гасим демон
			ctrl.ShutdownApp(ctx)
		},
		Mac: &mac.Options{
			TitleBar:             mac.TitleBarDefault(),
			Appearance:           mac.NSAppearanceNameDarkAqua,
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			About: &mac.AboutInfo{
				Title:   title + " v" + appVersion,
				Message: "macOS · sing-box · OpenVPN\nby MaxDeffron",
			},
		},
	})
	if err != nil {
		os.Exit(1)
	}
}
