package netguard

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsRegPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

var (
	modWininet              = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW  = modWininet.NewProc("InternetSetOptionW")
	defaultProxyBypassItems = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

type proxyKey interface {
	GetIntegerValue(string) (uint64, uint32, error)
	GetStringValue(string) (string, uint32, error)
	SetDWordValue(string, uint32) error
	SetStringValue(string, string) error
	DeleteValue(string) error
}

const (
	missingServer uint8 = 1 << iota
	missingOverride
	missingEnable
)

func readProxy(k proxyKey) (s proxyState, err error) {
	for name, field := range map[string]*string{"ProxyServer": &s.Server, "ProxyOverride": &s.Override} {
		v, kind, err := k.GetStringValue(name)
		switch {
		case errors.Is(err, registry.ErrNotExist):
			if name == "ProxyServer" {
				s.Missing |= missingServer
			} else {
				s.Missing |= missingOverride
			}
		case err != nil:
			return s, err
		case kind != registry.SZ:
			return s, fmt.Errorf("unexpected %s registry type", name)
		default:
			*field = v
		}
	}
	enabled, kind, err := k.GetIntegerValue("ProxyEnable")
	switch {
	case errors.Is(err, registry.ErrNotExist):
		s.Missing |= missingEnable
	case err != nil:
		return s, err
	case kind != registry.DWORD:
		return s, fmt.Errorf("unexpected ProxyEnable registry type")
	default:
		s.Enabled = uint32(enabled)
	}
	return s, nil
}

func (j *GuardJournal) ownsProxy(cur proxyState) bool {
	if !j.ProxyActive {
		return false
	}
	addr, err := netip.ParseAddrPort(j.OurProxyAddress)
	if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 {
		return false
	}
	if j.PartialProxy != nil {
		return *j.PartialProxy == cur
	}
	if cur.Missing != 0 || cur.Enabled != 1 || cur.Server != j.OurProxyAddress {
		return false
	}
	// Earlier journals did not record the bypass list.
	if j.OurProxyOverride == "" {
		return cur.Override == defaultProxyBypassItems || strings.HasPrefix(cur.Override, defaultProxyBypassItems+";")
	}
	return cur.Override == j.OurProxyOverride
}

// writeProxy returns the exact last state we wrote. Recheck between writes
// so an intervening edit never becomes part of our recovery snapshot.
func writeProxy(k proxyKey, from, to proxyState) (proxyState, error) {
	for _, f := range []struct {
		name string
		bit  uint8
	}{{"ProxyServer", missingServer}, {"ProxyOverride", missingOverride}, {"ProxyEnable", missingEnable}} {
		next := from
		next.Missing = from.Missing&^f.bit | to.Missing&f.bit
		switch f.bit {
		case missingServer:
			next.Server = to.Server
		case missingOverride:
			next.Override = to.Override
		case missingEnable:
			next.Enabled = to.Enabled
		}
		if next == from {
			continue
		}
		cur, err := readProxy(k)
		if err != nil {
			return from, err
		}
		if cur != from {
			return from, errors.New("настройки прокси изменены другой программой")
		}
		switch {
		case to.Missing&f.bit != 0:
			err = k.DeleteValue(f.name)
		case f.bit == missingServer:
			err = k.SetStringValue(f.name, to.Server)
		case f.bit == missingOverride:
			err = k.SetStringValue(f.name, to.Override)
		default:
			err = k.SetDWordValue(f.name, to.Enabled)
		}
		if err != nil {
			return from, err
		}
		from = next
	}
	return from, nil
}

func EnableSystemProxy(store *JournalStore, listenPort uint16, extraBypass []string) error {
	if listenPort == 0 {
		return errors.New("неверный порт системного прокси")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	bypass := defaultProxyBypassItems
	if len(extraBypass) > 0 {
		bypass += ";" + strings.Join(extraBypass, ";")
	}
	desired := proxyState{Server: fmt.Sprintf("127.0.0.1:%d", listenPort), Override: bypass, Enabled: 1}
	if err := applyProxy(store, k, desired); err != nil {
		return err
	}
	refreshWinINet()
	return nil
}

func applyProxy(store *JournalStore, k proxyKey, desired proxyState) error {
	prev, err := readProxy(k)
	if err != nil {
		return err
	}
	j, err := store.Load()
	if errors.Is(err, os.ErrNotExist) {
		j = &GuardJournal{}
	} else if err != nil {
		return err
	}
	if !j.ownsProxy(prev) {
		j.PrevProxyEnable = uint64(prev.Enabled)
		j.PrevProxyServer = prev.Server
		j.PrevProxyOverride = prev.Override
		j.PrevProxyMissing = prev.Missing
	}
	j.ProxyActive, j.OurProxyAddress, j.OurProxyOverride = true, desired.Server, desired.Override
	j.PartialProxy = nil
	if err := store.Save(j); err != nil {
		return err
	}
	cur, err := writeProxy(k, prev, desired)
	if err != nil {
		j.PartialProxy = &cur
		_, rollbackErr := restoreProxy(store, j, k)
		return errors.Join(err, rollbackErr)
	}
	return nil
}

// The legacy force flag never grants authority over another app's proxy.
func DisableSystemProxy(store *JournalStore, _ bool) (bool, error) {
	j, err := store.Load()
	if errors.Is(err, os.ErrNotExist) || (err == nil && !j.ProxyActive) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	changed, err := restoreProxy(store, j, k)
	if changed {
		refreshWinINet()
	}
	return changed, err
}

func restoreProxy(store *JournalStore, j *GuardJournal, k proxyKey) (bool, error) {
	cur, err := readProxy(k)
	if err != nil {
		return false, err
	}
	owned := j.ownsProxy(cur)
	if owned {
		prev := proxyState{Server: j.PrevProxyServer, Override: j.PrevProxyOverride, Enabled: uint32(j.PrevProxyEnable), Missing: j.PrevProxyMissing}
		written, err := writeProxy(k, cur, prev)
		if err != nil {
			j.PartialProxy = &written
			return written != cur, errors.Join(err, store.Save(j))
		}
	}
	j.ProxyActive = false
	j.PartialProxy = nil
	if !j.TunActive && !j.DPIActive {
		return owned, store.Clear()
	}
	return owned, store.Save(j)
}

func refreshWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}
