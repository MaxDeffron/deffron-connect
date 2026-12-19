package parser

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"myvpn/internal/model"
)

// DefaultDeviceHWID генерирует стабильный анонимизированный 32-символьный идентификатор устройства (^[0-9a-f]{32}$).
// Он не раскрывает сырой MachineGuid/имя ПК наружу, но остаётся неизменным на этой машине,
// чтобы при обновлениях подписки в Remnawave/Happ не занимались лишние слоты лимита устройств.
func DefaultDeviceHWID() string {
	seed := readWindowsMachineGuid()
	if seed == "" {
		host, _ := os.Hostname()
		seed = "fallback-host:" + host
	}
	sum := sha256.Sum256([]byte("myvpn-hwid-v1:" + strings.ToLower(strings.TrimSpace(seed))))
	return hex.EncodeToString(sum[:16]) // 32 hex-символа (проходит regex Remnawave /^[a-zA-Z0-9=-]{10,64}$/)
}

func readWindowsMachineGuid() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(val)
}

func detectWindowsMajorVersion() string {
	maj, _, build := windows.RtlGetNtVersionNumbers()
	if maj >= 10 && build >= 22000 {
		return "11"
	}
	if maj > 0 {
		return "10"
	}
	return "11"
}

// ApplyClientHeaders выставляет заголовки User-Agent и HWID-идентификации устройства под выбранный клиент.
func ApplyClientHeaders(req *http.Request, mode model.SubClientMode, hwid string) {
	cleanHWID := sanitizeHWID(hwid)
	osVer := detectWindowsMajorVersion()

	switch mode {
	case model.SubClientHapp:
		req.Header.Set("User-Agent", "Happ/3.5.0/windows")
	case model.SubClientV2RayTun:
		req.Header.Set("User-Agent", "v2RayTun/3.10.28 (Windows)")
	case model.SubClientMihomo:
		req.Header.Set("User-Agent", "clash.meta/1.19.3")
	default:
		req.Header.Set("User-Agent", "HiddifyNext/4.0.0(windows) like ClashMeta v2ray sing-box")
	}

	req.Header.Set("Accept", "*/*")
	if cleanHWID != "" {
		req.Header.Set("x-hwid", cleanHWID)
		req.Header.Set("x-device-os", "Windows")
		req.Header.Set("x-ver-os", osVer)
		req.Header.Set("x-device-model", "Desktop PC")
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

// IsPlaceholderNodes определяет, вернула ли панель вместо реальных серверов ноду-заглушку
// (например `vless://...@0.0.0.0:1#App not supported` при фильтрации клиента в Remnawave/Marzban).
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
