// Package integrity checks only shipped files. A writable portable directory
// must never be the source of its own expected hashes.
package integrity

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Group string

const (
	Core    Group = "core"
	Tunnel  Group = "tun"
	Service Group = "service"
	DPI     Group = "dpi"
)

type Check struct {
	Group Group  `json:"group"`
	State string `json:"state"`
	File  string `json:"file,omitempty"`
}

type Failure struct {
	Check
	cause error
}

func (f *Failure) Error() string {
	return "Не пройдена проверка компонентов. Откройте диагностику. (" + f.File + " / " + f.State + ")"
}
func (f *Failure) Unwrap() error { return f.cause }

type entry struct{ file, digest string }

//go:embed runtime.sha256
var manifest string

// Injected into the desktop by build.ps1 after building the matching service.
var helperSHA256 string
var catalog = parseCatalog(manifest)
var errUnsafe = errors.New("unsafe component path")

func parseCatalog(data string) map[Group][]entry {
	result := make(map[Group][]entry)
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		digest, file, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "  ")
		group := DPI
		switch file {
		case "sing-box.exe":
			group = Core
		case "wintun.dll":
			group = Tunnel
		default:
			if !strings.HasPrefix(file, "zapret/") {
				panic("unknown component")
			}
		}
		b, err := hex.DecodeString(digest)
		key := strings.ToLower(file)
		if !ok || err != nil || len(b) != sha256.Size || !fs.ValidPath(file) || strings.ContainsAny(file, `\:`) || seen[key] {
			panic("invalid embedded runtime.sha256")
		}
		seen[key] = true
		result[group] = append(result[group], entry{file, digest})
	}
	if len(result[Core]) != 1 || len(result[Tunnel]) != 1 || len(result[DPI]) == 0 {
		panic("incomplete embedded runtime.sha256")
	}
	result[Service] = []entry{{"myvpn-service.exe", helperSHA256}}
	return result
}

// Files returns a copy of the allowlist for staging into the service directory.
func Files(g Group) []string {
	var files []string
	for _, e := range catalog[g] {
		files = append(files, e.file)
	}
	return files
}

// Hold keeps read handles open through process creation. Always call the
// returned release on success. A cached diagnostic result never grants access.
func Hold(bin string, groups ...Group) (func(), error) {
	return hold(bin, catalog, groups...)
}

func hold(bin string, entries map[Group][]entry, groups ...Group) (func(), error) {
	var opened []*os.File
	closeAll := func() {
		for _, f := range opened {
			_ = f.Close()
		}
	}
	for _, g := range groups {
		if len(entries[g]) == 0 {
			closeAll()
			return nil, &Failure{Check{g, "unverified", ""}, nil}
		}
		for _, e := range entries[g] {
			f, state, err := verify(bin, e)
			if state != "" {
				closeAll()
				return nil, &Failure{Check{g, state, e.file}, err}
			}
			opened = append(opened, f)
		}
	}
	return closeAll, nil
}

func verify(bin string, e entry) (*os.File, string, error) {
	path := filepath.Join(bin, filepath.FromSlash(e.file))
	dir := filepath.Clean(bin)
	if err := checkDir(dir); err != nil {
		return nil, reason(err), err
	}
	parts := strings.Split(e.file, "/")
	for _, part := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, part)
		if err := checkDir(dir); err != nil {
			return nil, reason(err), err
		}
	}
	f, err := openRead(path)
	if err != nil {
		return nil, reason(err), err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = errUnsafe
		}
		return nil, reason(err), err
	}
	if len(e.digest) != 2*sha256.Size {
		f.Close()
		return nil, "unverified", nil
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		f.Close()
		return nil, reason(err), err
	}
	if hex.EncodeToString(h.Sum(nil)) != e.digest {
		f.Close()
		return nil, "changed", nil
	}
	return f, "", nil
}

func reason(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	case errors.Is(err, errUnsafe):
		return "unsafe"
	case locked(err):
		return "locked"
	default:
		return "unreadable"
	}
}

// Scan reports the first failure per group, with no absolute paths or OS
// error strings. A missing optional kit differs from a partial installation.
func Scan(bin string) []Check {
	checks := make([]Check, 0, 4)
	for _, g := range []Group{Core, Tunnel, Service, DPI} {
		c := Check{Group: g, State: "verified"}
		if g == DPI {
			if _, err := os.Lstat(filepath.Join(bin, "zapret")); errors.Is(err, os.ErrNotExist) {
				c.State = "optional"
				checks = append(checks, c)
				continue
			}
		}
		release, err := Hold(bin, g)
		if err != nil {
			c = err.(*Failure).Check
		} else {
			release()
		}
		checks = append(checks, c)
	}
	return checks
}
