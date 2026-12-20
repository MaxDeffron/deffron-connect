package killswitch

import (
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// WFP matches a full NT image path. Never expand a basename or a folder
// into a machine-wide exception, or let IPC input initiate UNC lookups.
type appIDFunc func(string) (string, error)

func executable(path string, resolve appIDFunc) (string, error) {
	path = filepath.FromSlash(path)
	if len(path) < 4 || !utf8.ValidString(path) || !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 ||
		path[1] != ':' || path != filepath.Clean(path) || !filepath.IsLocal(path[3:]) ||
		strings.ContainsAny(path[3:], "\x00:*?\"<>|") || !strings.EqualFold(filepath.Ext(path), ".exe") {
		return "", errors.New("expected an absolute local executable path")
	}
	for _, part := range strings.Split(path[3:], `\`) {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", errors.New("ambiguous executable path")
		}
	}
	id, err := resolve(path)
	if err == nil && (id == "" || strings.IndexByte(id, 0) != -1) {
		return "", errors.New("invalid WFP application ID")
	}
	return id, err
}

func localAppID(path string) (string, error) {
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return "", errors.New("expected a fixed local drive")
	}
	// Check parents before descending, including junctions and symlinks.
	current := path[:3]
	for _, part := range strings.Split(path[3:], `\`) {
		current = filepath.Join(current, part)
		p, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return "", err
		}
		attrs, err := windows.GetFileAttributes(p)
		if err != nil {
			return "", err
		}
		isDir := attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || isDir != (current != path) {
			return "", errors.New("unsupported executable path")
		}
	}
	return wf.AppID(path)
}
