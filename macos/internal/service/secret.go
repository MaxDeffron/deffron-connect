package service

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"myvpn/internal/netguard"
)

// EnsureIPCToken читает существующий или создаёт новый случайный токен для защиты локального IPC между UI и LaunchDaemon.
func EnsureIPCToken(dataDir string) (string, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", err
	}
	netguard.SyncOwnerToUserDir(dataDir, dataDir)
	tokPath := filepath.Join(dataDir, "ipc.token")
	if b, err := os.ReadFile(tokPath); err == nil {
		if tok := strings.TrimSpace(string(b)); len(tok) >= 32 {
			netguard.SyncOwnerToUserDir(tokPath, dataDir)
			return tok, nil
		}
	}

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw)
	if err := os.WriteFile(tokPath, []byte(tok), 0o600); err != nil {
		return "", err
	}
	netguard.SyncOwnerToUserDir(tokPath, dataDir)
	return tok, nil
}

// IsCurrentProcessAdmin проверяет, запущен ли текущий процесс от имени root (UID 0 на macOS).
func IsCurrentProcessAdmin() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	return os.Geteuid() == 0
}
