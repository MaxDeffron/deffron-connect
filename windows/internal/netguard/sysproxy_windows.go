package netguard

import (
	"fmt"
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

// EnableSystemProxy включает системный прокси текущего пользователя (HKCU) и сохраняет откат в журнал.
func EnableSystemProxy(store *JournalStore, listenPort uint16, extraBypass []string) error {
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", listenPort)

	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("не удалось открыть реестр Internet Settings: %w", err)
	}
	defer key.Close()

	prevEnable, _, _ := key.GetIntegerValue("ProxyEnable")
	prevServer, _, _ := key.GetStringValue("ProxyServer")
	prevOverride, _, _ := key.GetStringValue("ProxyOverride")

	j, err := store.Load()
	if err != nil || j == nil {
		j = &GuardJournal{}
	}
	// Сохраняем исходные пользовательские настройки только если прокси ещё не был выставлен нами
	if !j.ProxyActive && prevServer != proxyAddr {
		j.PrevProxyEnable = prevEnable
		j.PrevProxyServer = prevServer
		j.PrevProxyOverride = prevOverride
	}
	j.ProxyActive = true
	j.OurProxyAddress = proxyAddr
	if err := store.Save(j); err != nil {
		return err
	}

	bypass := defaultProxyBypassItems
	if len(extraBypass) > 0 {
		bypass = bypass + ";" + strings.Join(extraBypass, ";")
	}

	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyOverride", bypass); err != nil {
		return err
	}

	refreshWinINet()
	return nil
}

// DisableSystemProxy откатывает системный прокси к состоянию до включения (или выключает ProxyEnable).
func DisableSystemProxy(store *JournalStore, forceClear bool) (bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer key.Close()

	curEnable, _, _ := key.GetIntegerValue("ProxyEnable")
	curServer, _, _ := key.GetStringValue("ProxyServer")

	j, _ := store.Load()
	if j != nil && j.ProxyActive {
		// Если до нас у пользователя не было своего прокси (или это был наш порт) — чисто выключаем
		if j.PrevProxyEnable == 0 || j.PrevProxyServer == j.OurProxyAddress || forceClear {
			_ = key.SetDWordValue("ProxyEnable", 0)
		} else {
			_ = key.SetDWordValue("ProxyEnable", uint32(j.PrevProxyEnable))
			_ = key.SetStringValue("ProxyServer", j.PrevProxyServer)
			_ = key.SetStringValue("ProxyOverride", j.PrevProxyOverride)
		}
		j.ProxyActive = false
		if !j.TunActive && !j.DPIActive {
			_ = store.Clear()
		} else {
			_ = store.Save(j)
		}
		refreshWinINet()
		return true, nil
	}

	if forceClear && curEnable != 0 {
		_ = key.SetDWordValue("ProxyEnable", 0)
		refreshWinINet()
		return true, nil
	}
	_ = curServer
	return false, nil
}

func refreshWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}
