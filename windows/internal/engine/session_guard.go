package engine

import (
	"fmt"

	"myvpn/internal/model"
)

// A session can outlive any single core process. The Windows service
// owns all protected sessions, including launches from an elevated desktop.
type SessionGuard interface {
	Arm(model.AppSettings, string) error
	Release() error
	Active() bool
}

// The caller validates its configuration first. Keep the guard active if
// replacing the core fails, including on a switch to a different profile.
func StartGuarded(guard SessionGuard, settings model.AppSettings, corePath string, start func() (int, error)) (int, error) {
	if settings.ProtectTunnel() {
		if err := guard.Arm(settings, corePath); err != nil {
			return 0, fmt.Errorf("Не удалось включить Kill Switch: %w", err)
		}
		if !guard.Active() {
			return 0, fmt.Errorf("Защита Kill Switch недоступна")
		}
	} else if err := ReleaseGuard(guard); err != nil {
		return 0, err
	}
	return start()
}

// Only explicit disconnect, opt-out, recovery and app shutdown end protection.
// No core exit notification or node health check goes through this path.
func ReleaseGuard(guard SessionGuard) error {
	if guard.Active() {
		if err := guard.Release(); err != nil {
			return fmt.Errorf("Не удалось снять блокировку Kill Switch: %w", err)
		}
	}
	return nil
}
