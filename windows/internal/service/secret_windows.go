package service

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// EnsureIPCToken читает существующий или создаёт новый случайный токен для защиты локального IPC между UI и службой.
func EnsureIPCToken(dataDir string) (string, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", err
	}
	tokPath := filepath.Join(dataDir, "ipc.token")
	if b, err := os.ReadFile(tokPath); err == nil {
		if tok := strings.TrimSpace(string(b)); len(tok) >= 32 {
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
	return tok, nil
}

// IsCurrentProcessAdmin проверяет, запущен ли текущий процесс с правами Администратора.
func IsCurrentProcessAdmin() bool {
	// Чтение защищённого системного устройства \\.\PHYSICALDRIVE0 или проверка токена элевации:
	// используем штатный токен через golang.org/x/sys/windows в client_windows.go.
	return checkTokenElevated()
}
