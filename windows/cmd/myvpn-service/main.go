package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows/svc"

	"myvpn/internal/netguard"
	"myvpn/internal/service"
)

func resolveAppRoot() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	// Если бинарник лежит внутри dist/ или bin/, но рядом есть bin/sing-box.exe — используем его папку.
	if _, err := os.Stat(filepath.Join(dir, "bin", "sing-box.exe")); err == nil {
		return dir
	}
	parent := filepath.Dir(dir)
	if _, err := os.Stat(filepath.Join(parent, "bin", "sing-box.exe")); err == nil {
		return parent
	}
	return dir
}

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	exePath, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}

	switch cmd {
	case "install", "install-auto":
		if err := service.InstallAndStartService(exePath, cmd == "install-auto"); err != nil {
			fmt.Fprintf(os.Stderr, "install error: %v\n", err)
			os.Exit(2)
		}
		return

	case "set-manual", "set-auto":
		if err := service.UpdateInstalledServiceStartType(cmd == "set-auto"); err != nil {
			fmt.Fprintf(os.Stderr, "update start type error: %v\n", err)
			os.Exit(2)
		}
		return

	case "uninstall":
		rootDir := resolveAppRoot()
		journal := netguard.NewJournalStore(filepath.Join(rootDir, "data"))
		_, _ = netguard.DisableSystemProxy(journal, false)

		if !service.IsCurrentProcessAdmin() {
			if err := service.RunElevatedServiceCommand(exePath, "uninstall"); err != nil {
				fmt.Fprintf(os.Stderr, "elevation error: %v\n", err)
				os.Exit(2)
			}
			return
		}
		if err := service.StopAndUninstallService(rootDir); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall error: %v\n", err)
			os.Exit(2)
		}
		return

	case "run", "--console":
		rootDir := resolveAppRoot()
		daemon, err := service.NewDaemon(rootDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "daemon init error: %v\n", err)
			os.Exit(3)
		}

		isWinSvc, _ := svc.IsWindowsService()
		if isWinSvc && cmd != "--console" {
			if err := svc.Run(service.WindowsServiceName, daemon); err != nil {
				os.Exit(4)
			}
			return
		}

		// Консольный режим (для локальной отладки)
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
