package netguard

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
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

type networksetupFunc func(...string) (string, error)

func runNetworksetup(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, networksetupBin, args...).Output()
	if err != nil {
		return "", fmt.Errorf("networksetup %s: %w", args[0], err)
	}
	if strings.Contains(string(out), "** Error:") {
		return "", fmt.Errorf("networksetup отклонил команду %s", args[0])
	}
	return string(out), nil
}

func EnableSystemProxy(store *JournalStore, listenPort uint16, extraBypass []string) error {
	return enableMacProxy(store, listenPort, extraBypass, runNetworksetup)
}

func enableMacProxy(store *JournalStore, port uint16, extra []string, run networksetupFunc) error {
	if port == 0 {
		return errors.New("неверный порт системного прокси")
	}
	j, err := store.Load()
	if errors.Is(err, os.ErrNotExist) {
		j = &GuardJournal{}
	} else if err != nil {
		return err
	}
	if j.ProxyActive {
		// On reconnect snapshot any manual changes made since the previous apply.
		if _, err := restoreMacProxy(store, j, run); err != nil {
			return err
		}
	}
	services, err := run("-listallnetworkservices")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(services, "\n") {
		svc := strings.TrimSpace(line)
		if svc == "" || strings.HasPrefix(svc, "An asterisk") || strings.HasPrefix(svc, "*") {
			continue
		}
		snapshot, err := readMacServiceProxyState(svc, run)
		if err != nil {
			return err
		}
		j.MacProxyBackups = append(j.MacProxyBackups, snapshot)
	}
	if len(j.MacProxyBackups) == 0 {
		return errors.New("не найдено активных сетевых служб macOS (networksetup)")
	}
	j.ProxyActive = true
	j.OurProxyAddress = fmt.Sprintf("127.0.0.1:%d", port)
	j.MacProxyBypass = append(slices.Clone(defaultMacBypassDomains), extra...)
	if err := store.Save(j); err != nil {
		return err
	}

	portText := strconv.Itoa(int(port))
	for _, backup := range j.MacProxyBackups {
		for _, kind := range []string{"webproxy", "securewebproxy", "socksfirewallproxy"} {
			if _, err = run("-set"+kind, backup.Service, "127.0.0.1", portText); err != nil {
				break
			}
		}
		if err == nil {
			_, err = run(append([]string{"-setproxybypassdomains", backup.Service}, j.MacProxyBypass...)...)
		}
		if err != nil {
			_, rollback := restoreMacProxy(store, j, run)
			return errors.Join(err, rollback)
		}
	}
	return nil
}

// Even an explicit recovery may only change proxy settings we still own.
func DisableSystemProxy(store *JournalStore, _ bool) (bool, error) {
	j, err := store.Load()
	if errors.Is(err, os.ErrNotExist) || (err == nil && !j.ProxyActive) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return restoreMacProxy(store, j, runNetworksetup)
}

func restoreMacProxy(store *JournalStore, j *GuardJournal, run networksetupFunc) (bool, error) {
	addr, err := netip.ParseAddrPort(j.OurProxyAddress)
	if err != nil || !j.ProxyActive || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 {
		return false, errors.New("некорректный адрес прокси в журнале восстановления")
	}
	var changed bool
	var failures []error
	for _, prev := range j.MacProxyBackups {
		cur, err := readMacServiceProxyState(prev.Service, run)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		// networksetup manages three independent proxy endpoints on each service.
		// Never restore over a replacement or a proxy the user disabled.
		for _, p := range []struct {
			kind               string
			active             bool
			server, port       string
			enabledBefore      bool
			oldServer, oldPort string
		}{
			{"webproxy", cur.WebEnabled, cur.WebServer, cur.WebPort, prev.WebEnabled, prev.WebServer, prev.WebPort},
			{"securewebproxy", cur.SecureEnabled, cur.SecureServer, cur.SecurePort, prev.SecureEnabled, prev.SecureServer, prev.SecurePort},
			{"socksfirewallproxy", cur.SocksEnabled, cur.SocksServer, cur.SocksPort, prev.SocksEnabled, prev.SocksServer, prev.SocksPort},
		} {
			if !p.active || p.server+":"+p.port != j.OurProxyAddress {
				continue
			}
			if p.enabledBefore {
				_, err = run("-set"+p.kind, prev.Service, p.oldServer, p.oldPort)
			} else {
				_, err = run("-set"+p.kind+"state", prev.Service, "off")
			}
			if err != nil {
				failures = append(failures, err)
			} else {
				changed = true
			}
		}
		// The bypass list is an independent setting. It can still need a retry
		// after all three proxy endpoints were restored successfully.
		if len(j.MacProxyBypass) != 0 && slices.Equal(cur.BypassDomains, j.MacProxyBypass) {
			bypass := prev.BypassDomains
			if len(bypass) == 0 {
				bypass = []string{"Empty"}
			}
			if _, err := run(append([]string{"-setproxybypassdomains", prev.Service}, bypass...)...); err != nil {
				failures = append(failures, err)
			} else {
				changed = true
			}
		}
	}
	if len(failures) != 0 {
		return changed, errors.Join(failures...)
	}
	j.ProxyActive = false
	j.MacProxyBackups = nil
	j.MacProxyBypass = nil
	if j.TunActive {
		return changed, store.Save(j)
	}
	return changed, store.Clear()
}

func readMacServiceProxyState(svc string, run networksetupFunc) (MacServiceProxyBackup, error) {
	b := MacServiceProxyBackup{Service: svc}
	for _, field := range []struct {
		flag         string
		enabled      *bool
		server, port *string
	}{
		{"-getwebproxy", &b.WebEnabled, &b.WebServer, &b.WebPort},
		{"-getsecurewebproxy", &b.SecureEnabled, &b.SecureServer, &b.SecurePort},
		{"-getsocksfirewallproxy", &b.SocksEnabled, &b.SocksServer, &b.SocksPort},
	} {
		out, err := run(field.flag, svc)
		if err != nil {
			return b, err
		}
		known := false
		for _, line := range strings.Split(out, "\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "enabled":
				*field.enabled = strings.EqualFold(value, "yes")
				known = *field.enabled || strings.EqualFold(value, "no")
			case "server":
				*field.server = value
			case "port":
				*field.port = value
			}
		}
		if !known || (*field.enabled && (*field.server == "" || *field.port == "" || *field.port == "0")) {
			return b, fmt.Errorf("не удалось прочитать настройки прокси macOS (%s)", field.flag)
		}
	}
	out, err := run("-getproxybypassdomains", svc)
	if err != nil {
		return b, err
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.Contains(strings.ToLower(line), "aren't any bypass domains") {
			b.BypassDomains = append(b.BypassDomains, line)
		}
	}
	return b, nil
}
