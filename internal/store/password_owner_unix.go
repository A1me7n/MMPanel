//go:build unix

package store

import (
	"os"
	"syscall"
)

// A root process must not leave root-owned SQLite WAL/SHM files in a
// service account's directory or operate on an unrelated user's database.
func ownsPasswordDatabase(fi os.FileInfo) bool {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}
