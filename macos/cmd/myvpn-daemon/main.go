package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"myvpn/internal/service"
)

func resolveDefaultAppRoot() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if _, err := os.Stat(filepath.Join(dir, "sing-box")); err == nil {
		return filepath.Dir(dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "sing-box")); err == nil {
		return dir
	}
	parent := filepath.Dir(dir)
	if _, err := os.Stat(filepath.Join(parent, "bin", "sing-box")); err == nil {
		return parent
	}
	return dir
}

func main() {
	cmd := "run"
	var flagArgs []string
	if len(os.Args) > 1 {
		if len(os.Args[1]) > 0 && os.Args[1][0] != '-' {
			cmd = os.Args[1]
			flagArgs = os.Args[2:]
		} else {
			flagArgs = os.Args[1:]
		}
	}

	fs := flag.NewFlagSet("myvpn-daemon", flag.ContinueOnError)
	rootFlag := fs.String("root", "", "Корневая папка MyVPN (фоллбэк для bin/ и data/)")
	binFlag := fs.String("bin", "", "Папка с бинарником sing-box")
	dataFlag := fs.String("data", "", "Папка пользовательских данных data/")
	_ = fs.Parse(flagArgs)

	rootDir := *rootFlag
	if rootDir == "" {
		rootDir = resolveDefaultAppRoot()
	}
	if absRoot, err := filepath.Abs(rootDir); err == nil {
		rootDir = absRoot
	}

	binDir := *binFlag
	if binDir == "" {
		binDir = filepath.Join(rootDir, "bin")
	}
	if absBin, err := filepath.Abs(binDir); err == nil {
		binDir = absBin
	}

	dataDir := *dataFlag
	if dataDir == "" {
		dataDir = filepath.Join(rootDir, "data")
	}
	if absData, err := filepath.Abs(dataDir); err == nil {
		dataDir = absData
	}

	exePath, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}

	switch cmd {
	case "install", "install-auto":
		if !service.IsCurrentProcessAdmin() {
			if err := service.RunElevatedServiceCommand(exePath, binDir, dataDir, cmd); err != nil {
				fmt.Fprintf(os.Stderr, "elevation error: %v\n", err)
				os.Exit(2)
			}
			return
		}
		if err := service.InstallAndStartService(exePath, binDir, dataDir, cmd == "install-auto"); err != nil {
			fmt.Fprintf(os.Stderr, "install error: %v\n", err)
			os.Exit(2)
		}
		return

	case "uninstall":
		if !service.IsCurrentProcessAdmin() {
			if err := service.RunElevatedServiceCommand(exePath, binDir, dataDir, "uninstall"); err != nil {
				fmt.Fprintf(os.Stderr, "elevation error: %v\n", err)
				os.Exit(2)
			}
			return
		}
		if err := service.StopAndUninstallService(binDir, dataDir); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall error: %v\n", err)
			os.Exit(2)
		}
		return

	case "run", "--console":
		daemon, err := service.NewDaemon(binDir, dataDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "daemon init error: %v\n", err)
			os.Exit(3)
		}
		if err := daemon.StartHTTP(); err != nil {
			fmt.Fprintf(os.Stderr, "http listen error: %v\n", err)
			os.Exit(5)
		}
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		daemon.Shutdown()
	}
}
