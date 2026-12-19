package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"myvpn/internal/dpi"
)

const serviceBinary = "myvpn-service.exe"

var errOtherInstall = errors.New("служба принадлежит другой установке Deffron Connect")

// A service belongs to one user and portable installation. Each approved
// upgrade gets a new, private directory, so it can be staged before stopping
// the previous version. Never register a path in the writable portable tree.
type installation struct {
	source string
	owner  string
	prefix string
}

type deployment struct {
	root  string
	owner string
	hash  string
}

func installationFor(source, owner string) (installation, error) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return installation{}, err
	}
	if !filepath.IsAbs(source) || !strings.EqualFold(filepath.Base(source), serviceBinary) ||
		!strings.EqualFold(filepath.Base(filepath.Dir(source)), "bin") || strings.HasPrefix(source, `\\`) {
		return installation{}, errOtherInstall
	}
	pathID := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(source)) + "\x00" + owner))
	prefix := filepath.Join(programFiles, fmt.Sprintf("Deffron Connect Service-%x-", pathID[:12]))
	return installation{source: source, owner: owner, prefix: prefix}, nil
}

func fileDigest(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (d deployment) exe() string {
	return filepath.Join(d.root, "bin", serviceBinary)
}

func (d deployment) command() string {
	return syscall.EscapeArg(d.exe()) + " run " + d.owner + " " + d.hash
}

func (id installation) verify(cfg mgr.Config) (deployment, error) {
	if cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || cfg.DisplayName != WindowsDisplayName ||
		!strings.EqualFold(cfg.ServiceStartName, "LocalSystem") {
		return deployment{}, errOtherInstall
	}
	args, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if err != nil || len(args) != 4 || args[1] != "run" || args[2] != id.owner {
		return deployment{}, errOtherInstall
	}
	root := filepath.Dir(filepath.Dir(args[0]))
	nonce, ok := strings.CutPrefix(root, id.prefix)
	if !ok || len(nonce) != 24 || len(args[3]) != sha256.Size*2 {
		return deployment{}, errOtherInstall
	}
	if _, err := hex.DecodeString(nonce + args[3]); err != nil {
		return deployment{}, errOtherInstall
	}
	d := deployment{root: root, owner: id.owner, hash: args[3]}
	// Require the exact quoted command written by the installer, with no
	// extra arguments or path normalization through "..".
	if cfg.BinaryPathName != d.command() {
		return deployment{}, errOtherInstall
	}
	return d, nil
}

// The marker is accessible only to SYSTEM and administrators. Privileged
// updates and removal require it in addition to the SCM registration.
func (d deployment) checkMarker() error {
	attrs, err := fileAttributes(d.root)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errOtherInstall
	}
	b, err := os.ReadFile(filepath.Join(d.root, "installation.txt"))
	if err != nil || string(b) != d.command() {
		return errOtherInstall
	}
	return nil
}

func fileAttributes(name string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(p)
}

func (id installation) stage() (deployment, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return deployment{}, err
	}
	d := deployment{root: id.prefix + hex.EncodeToString(nonce[:]), owner: id.owner}
	// Protect the ACL at creation, including inherited files and subfolders.
	// OW limits the implicit owner grant when the installer uses a split token.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)")
	if err != nil {
		return deployment{}, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := windows.UTF16PtrFromString(d.root)
	if err != nil {
		return deployment{}, err
	}
	if err := windows.CreateDirectory(name, &sa); err != nil {
		return deployment{}, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(d.root)
		}
	}()
	if err := stageFiles(filepath.Dir(id.source), filepath.Dir(d.exe())); err != nil {
		return deployment{}, err
	}
	d.hash, err = fileDigest(d.exe())
	if err != nil {
		return deployment{}, err
	}
	if err := os.WriteFile(filepath.Join(d.root, "installation.txt"), []byte(d.command()), 0600); err != nil {
		return deployment{}, err
	}
	ok = true
	return d, nil
}

func approvedFile(rel string) bool {
	if !filepath.IsLocal(rel) {
		return false
	}
	dir, name := filepath.Dir(rel), filepath.Base(rel)
	ext := strings.ToLower(filepath.Ext(name))
	switch dir {
	case ".":
		return name == serviceBinary || name == "sing-box.exe" || name == "wintun.dll"
	case `zapret\bin`:
		switch strings.ToLower(name) {
		case "winws.exe", "cygwin1.dll", "windivert.dll", "windivert64.sys":
			return true
		default:
			return ext == ".bin"
		}
	case `zapret\lists`:
		return name == "list-exclude.txt" || name == "ipset-exclude.txt" || name == "ipset-all.base.txt"
	case `zapret\strategies`:
		return ext == ".bat" && dpi.ValidPresetID(name[:len(name)-len(ext)])
	}
	return false
}

// Copy bytes only during the elevated install. Do not inherit source ACLs,
// links, external kit maintenance scripts, arbitrary lists or user profiles.
func stageFiles(source, dest string) error {
	root, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, dir := range []string{".", `zapret\bin`, `zapret\lists`, `zapret\strategies`} {
		files, err := fs.ReadDir(root.FS(), filepath.ToSlash(dir))
		if dir != "." && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, e := range files {
			rel := filepath.Join(dir, e.Name())
			if !approvedFile(rel) {
				continue
			}
			if !e.Type().IsRegular() {
				return errors.New("недопустимый файл службы")
			}
			if err := copyFile(root, rel, filepath.Join(dest, rel)); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dest, "sing-box.exe")); err != nil {
		return err
	}
	return nil
}

func copyFile(root *os.Root, rel, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
		return err
	}
	src, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	return errors.Join(err, dst.Close())
}
