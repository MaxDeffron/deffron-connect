package parser

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"myvpn/internal/model"
)

var (
	ioPlatformUUIDRe = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)
	cachedMacUUID    string
	cachedMacVer     string
	macInfoOnce      sync.Once
)

// DefaultDeviceHWID генерирует стабильный анонимизированный 32-символьный идентификатор Mac (^[0-9a-f]{32}$).
// Не раскрывает сырой IOPlatformUUID/Hostname наружу, но остаётся постоянным на этом MacBook,
// чтобы при обновлениях подписки в Remnawave/Happ не занимались лишние слоты лимита устройств.
func DefaultDeviceHWID() string {
	seed := readMacHardwareUUID()
	if seed == "" {
		host, _ := os.Hostname()
		seed = "fallback-mac:" + host
	}
	sum := sha256.Sum256([]byte("myvpn-mac-hwid-v1:" + strings.ToLower(strings.TrimSpace(seed))))
	return hex.EncodeToString(sum[:16])
}

func loadMacSystemInfo() {
	macInfoOnce.Do(func() {
		if runtime.GOOS != "darwin" {
			cachedMacVer = "15.0"
			return
		}
		if out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output(); err == nil {
			if m := ioPlatformUUIDRe.FindStringSubmatch(string(out)); len(m) >= 2 {
				cachedMacUUID = strings.TrimSpace(m[1])
			}
		}
		if out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output(); err == nil {
			if v := strings.TrimSpace(string(out)); v != "" {
				cachedMacVer = v
			}
		}
		if cachedMacVer == "" {
			cachedMacVer = "15.0"
		}
	})
}

func readMacHardwareUUID() string {
	loadMacSystemInfo()
	return cachedMacUUID
}

func detectMacOSVersion() string {
	loadMacSystemInfo()
	return cachedMacVer
}

// ApplyClientHeaders выставляет заголовки User-Agent и HWID-идентификации под macOS.
func ApplyClientHeaders(req *http.Request, mode model.SubClientMode, hwid string) {
	cleanHWID := sanitizeHWID(hwid)
	osVer := detectMacOSVersion()

	switch mode {
	case model.SubClientHapp:
		req.Header.Set("User-Agent", "Happ/3.5.0/macos")
	case model.SubClientV2RayTun:
		req.Header.Set("User-Agent", "v2RayTun/3.10.28 (macOS)")
	case model.SubClientMihomo:
		req.Header.Set("User-Agent", "clash.meta/1.19.3")
	default:
		req.Header.Set("User-Agent", "HiddifyNext/4.0.0(macos) like ClashMeta v2ray sing-box")
	}

	req.Header.Set("Accept", "*/*")
	if cleanHWID != "" {
		req.Header.Set("x-hwid", cleanHWID)
		req.Header.Set("x-device-os", "macOS")
		req.Header.Set("x-ver-os", osVer)
		req.Header.Set("x-device-model", "MacBook")
	}
}

func sanitizeHWID(hwid string) string {
	trimmed := strings.TrimSpace(hwid)
	if len(trimmed) < 10 || len(trimmed) > 64 {
		return DefaultDeviceHWID()
	}
	for _, ch := range trimmed {
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '='
		if !ok {
			return DefaultDeviceHWID()
		}
	}
	return trimmed
}

// IsPlaceholderNodes определяет, вернула ли панель вместо реальных серверов ноду-заглушку.
func IsPlaceholderNodes(nodes []model.Node) (bool, string) {
	if len(nodes) == 0 {
		return true, "пустой список узлов"
	}
	realCount := 0
	var lastReason string
	for _, n := range nodes {
		srv := strings.ToLower(strings.TrimSpace(n.Server))
		name := strings.ToLower(strings.TrimSpace(n.Name))

		isDummyAddr := srv == "" || srv == "0.0.0.0" || srv == "127.0.0.1" || srv == "::" || srv == "::1" || srv == "localhost" || n.Port <= 1
		isUnsupportedTitle := strings.Contains(name, "app not supported") ||
			strings.Contains(name, "not supported") ||
			strings.Contains(name, "unsupported") ||
			strings.Contains(name, "hwid") ||
			strings.Contains(name, "update app") ||
			strings.Contains(name, "не поддерживается")

		if isDummyAddr || isUnsupportedTitle {
			lastReason = n.Name
			if lastReason == "" {
				lastReason = srv
			}
			continue
		}
		realCount++
	}
	if realCount == 0 {
		return true, lastReason
	}
	return false, ""
}
