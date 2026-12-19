package main

import (
	"fmt"
	"os"

	"myvpn/internal/service"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	args := os.Args[1:]
	switch {
	case len(args) == 3 && args[0] == "run":
		err = service.RunInstalledService(exe, args[1], args[2])
	case len(args) == 1:
		err = service.ManageService(exe, args[0], "")
	case len(args) == 2:
		err = service.ManageService(exe, args[0], args[1])
	default:
		err = fmt.Errorf("expected install, install-auto, set-manual, set-auto or uninstall")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
