package xray

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// tunIsRemoved: a closed adapter is kept for the next start of this process, without session and addresses.
const tunIsRemoved = false

// mayMakeTun tells whether this process may make a tun (switch_tun_test.go): it is elevated and wintun.dll is
// beside it, which it is not where go test puts the binary.
func mayMakeTun() bool {
	exe, err := os.Executable()
	if err != nil || !windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	_, err = os.Stat(filepath.Join(filepath.Dir(exe), "wintun.dll"))
	return err == nil
}
