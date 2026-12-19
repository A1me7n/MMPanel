//go:build !linux

package api

import (
	"os"
	"os/exec"
)

func connectorPrivate(fi os.FileInfo, perm os.FileMode) bool {
	return fi.Mode().Perm() == perm
}

func startConnectorProcess(*exec.Cmd) error { return os.ErrInvalid }
