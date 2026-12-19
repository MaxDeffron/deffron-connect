//go:build !windows

package netguard

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// SyncOwnerToUserDir передаёт владение созданным от имени root файлом/папкой реальному пользователю-владельцу dataDir,
// чтобы непривилегированный UI (uid 501) никогда не получал EACCES (permission denied) после работы LaunchDaemon.
func SyncOwnerToUserDir(targetPath, refDir string) {
	if os.Geteuid() != 0 || targetPath == "" {
		return
	}
	uid, gid, ok := detectNonRootOwner(refDir)
	if !ok {
		return
	}
	_ = os.Chown(targetPath, uid, gid)
}

// SyncTreeOwnerToUserDir рекурсивно выравнивает владельца папки данных (без перехода по симлинкам).
func SyncTreeOwnerToUserDir(rootPath, refDir string) {
	if os.Geteuid() != 0 || rootPath == "" {
		return
	}
	uid, gid, ok := detectNonRootOwner(refDir)
	if !ok {
		return
	}
	_ = filepath.WalkDir(rootPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		_ = os.Chown(p, uid, gid)
		return nil
	})
}

func detectNonRootOwner(refDir string) (int, int, bool) {
	if sUid := os.Getenv("SUDO_UID"); sUid != "" {
		if u, err := strconv.Atoi(sUid); err == nil && u > 0 {
			g, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
			if g <= 0 {
				g = 20 // staff на macOS
			}
			return u, g, true
		}
	}
	cur := filepath.Clean(refDir)
	for i := 0; i < 6 && cur != "" && cur != "/" && cur != "."; i++ {
		if info, err := os.Stat(cur); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid > 0 {
				return int(st.Uid), int(st.Gid), true
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return 0, 0, false
}
