//go:build unix

package store

import (
	"os"

	"golang.org/x/sys/unix"
)

// LockMaster prevents a second instance from applying a restore while the
// original instance still holds old sessions and in-memory agent state.
func LockMaster(dbPath string) (*os.File, error) {
	f, err := os.OpenFile(dbPath+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
