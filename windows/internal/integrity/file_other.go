//go:build !windows

package integrity

import "os"

// Offline verification of the Windows kit on development hosts.
func locked(error) bool { return false }
func checkDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errUnsafe
	}
	return nil
}
func openRead(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errUnsafe
	}
	return os.Open(path)
}
