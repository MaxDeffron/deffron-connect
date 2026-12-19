package netguard

import (
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

const networksetupBin = "/usr/sbin/networksetup"

var defaultMacBypassDomains = []string{
	"localhost",
	"127.0.0.1",
	"*.local",
	"169.254/16",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

// EnableSystemProxy включает HTTP/HTTPS/SOCKS системный прокси на активных сетевых службах macOS (Wi-Fi, Ethernet)
// через штатный networksetup и сохраняет исходное состояние в GuardJournal для точного отката.
func EnableSystemProxy(store *JournalStore, listenPort uint16, extraBypass []string) error {
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", listenPort)
	portStr := strconv.Itoa(int(listenPort))

	j, err := store.Load()
	if err != nil || j == nil {
		j = &GuardJournal{}
	}

	if runtime.GOOS != "darwin" {
		j.ProxyActive = true
		j.OurProxyAddress = proxyAddr
		return store.Save(j)
	}

	services := listActiveMacNetworkServices()
	if len(services) == 0 {
		return fmt.Errorf("не найдено активных сетевых служб macOS (networksetup)")
	}

	if !j.ProxyActive {
		var backups []MacServiceProxyBackup
		for _, svc := range services {
			backups = append(backups, readMacServiceProxyState(svc))
		}
		j.MacProxyBackups = backups
	}
	j.ProxyActive = true
	j.OurProxyAddress = proxyAddr
	if err := store.Save(j); err != nil {
		return err
	}

	bypass := append([]string{}, defaultMacBypassDomains...)
	bypass = append(bypass, extraBypass...)

	var firstErr error
	applied := 0
	for _, svc := range services {
		e1 := exec.Command(networksetupBin, "-setwebproxy", svc, "127.0.0.1", portStr).Run()
		e2 := exec.Command(networksetupBin, "-setsecurewebproxy", svc, "127.0.0.1", portStr).Run()
		e3 := exec.Command(networksetupBin, "-setsocksfirewallproxy", svc, "127.0.0.1", portStr).Run()
		if e1 != nil || e2 != nil || e3 != nil {
			if firstErr == nil {
				for _, e := range []error{e1, e2, e3} {
					if e != nil {
						firstErr = e
						break
					}
				}
			}
			continue
		}
		applied++
		args := append([]string{"-setproxybypassdomains", svc}, bypass...)
		_ = exec.Command(networksetupBin, args...).Run()
	}
	if applied == 0 && firstErr != nil {
		j.ProxyActive = false
		if !j.TunActive {
			_ = store.Clear()
		} else {
			_ = store.Save(j)
		}
		return fmt.Errorf("networksetup отклонил настройку прокси: %w", firstErr)
	}
	return nil
}

// DisableSystemProxy откатывает системный прокси macOS к состоянию до включения (или выключает его на всех службах).
func DisableSystemProxy(store *JournalStore, forceClear bool) (bool, error) {
	j, _ := store.Load()

	if runtime.GOOS != "darwin" {
		if j != nil && j.ProxyActive {
			j.ProxyActive = false
			if !j.TunActive {
				_ = store.Clear()
			} else {
				_ = store.Save(j)
			}
			return true, nil
		}
		return false, nil
	}

	if j != nil && j.ProxyActive {
		if len(j.MacProxyBackups) > 0 && !forceClear {
			for _, b := range j.MacProxyBackups {
				restoreMacServiceProxyState(b, j.OurProxyAddress)
			}
		} else {
			for _, svc := range listActiveMacNetworkServices() {
				turnOffMacServiceProxies(svc)
			}
		}
		j.ProxyActive = false
		j.MacProxyBackups = nil
		if !j.TunActive {
			_ = store.Clear()
		} else {
			_ = store.Save(j)
		}
		return true, nil
	}

	if forceClear {
		svcs := listActiveMacNetworkServices()
		for _, svc := range svcs {
			turnOffMacServiceProxies(svc)
		}
		return len(svcs) > 0, nil
	}
	return false, nil
}

func turnOffMacServiceProxies(svc string) {
	_ = exec.Command(networksetupBin, "-setwebproxystate", svc, "off").Run()
	_ = exec.Command(networksetupBin, "-setsecurewebproxystate", svc, "off").Run()
	_ = exec.Command(networksetupBin, "-setsocksfirewallproxystate", svc, "off").Run()
}

func restoreMacServiceProxyState(b MacServiceProxyBackup, ourAddr string) {
	webAddr := fmt.Sprintf("%s:%s", b.WebServer, b.WebPort)
	if b.WebEnabled && b.WebServer != "" && webAddr != ourAddr {
		_ = exec.Command(networksetupBin, "-setwebproxy", b.Service, b.WebServer, b.WebPort).Run()
	} else {
		_ = exec.Command(networksetupBin, "-setwebproxystate", b.Service, "off").Run()
	}

	secAddr := fmt.Sprintf("%s:%s", b.SecureServer, b.SecurePort)
	if b.SecureEnabled && b.SecureServer != "" && secAddr != ourAddr {
		_ = exec.Command(networksetupBin, "-setsecurewebproxy", b.Service, b.SecureServer, b.SecurePort).Run()
	} else {
		_ = exec.Command(networksetupBin, "-setsecurewebproxystate", b.Service, "off").Run()
	}

	socksAddr := fmt.Sprintf("%s:%s", b.SocksServer, b.SocksPort)
	if b.SocksEnabled && b.SocksServer != "" && socksAddr != ourAddr {
		_ = exec.Command(networksetupBin, "-setsocksfirewallproxy", b.Service, b.SocksServer, b.SocksPort).Run()
	} else {
		_ = exec.Command(networksetupBin, "-setsocksfirewallproxystate", b.Service, "off").Run()
	}

	if len(b.BypassDomains) > 0 {
		args := append([]string{"-setproxybypassdomains", b.Service}, b.BypassDomains...)
		_ = exec.Command(networksetupBin, args...).Run()
	}
}

func listActiveMacNetworkServices() []string {
	out, err := exec.Command(networksetupBin, "-listallnetworkservices").Output()
	if err != nil {
		return nil
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services
}

func readMacServiceProxyState(svc string) MacServiceProxyBackup {
	b := MacServiceProxyBackup{Service: svc}
	b.WebEnabled, b.WebServer, b.WebPort = parseNetworksetupProxyInfo(svc, "-getwebproxy")
	b.SecureEnabled, b.SecureServer, b.SecurePort = parseNetworksetupProxyInfo(svc, "-getsecurewebproxy")
	b.SocksEnabled, b.SocksServer, b.SocksPort = parseNetworksetupProxyInfo(svc, "-getsocksfirewallproxy")

	if out, err := exec.Command(networksetupBin, "-getproxybypassdomains", svc).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.Contains(strings.ToLower(line), "aren't any bypass domains") {
				b.BypassDomains = append(b.BypassDomains, line)
			}
		}
	}
	return b
}

func parseNetworksetupProxyInfo(svc, flag string) (enabled bool, server, port string) {
	out, err := exec.Command(networksetupBin, flag, svc).Output()
	if err != nil {
		return false, "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "enabled":
			enabled = strings.EqualFold(val, "yes")
		case "server":
			server = val
		case "port":
			if val != "0" {
				port = val
			}
		}
	}
	return enabled, server, port
}
