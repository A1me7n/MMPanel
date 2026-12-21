package update

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

func backupAgent(from, dir string) (string, error) {
	src, err := os.Open(from)
	if err != nil {
		return "", err
	}
	defer src.Close()
	f, err := os.CreateTemp(dir, ".backup-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(src, maxBinary+1))
	if err != nil || n < 1 || n > maxBinary || f.Chmod(0700) != nil || f.Sync() != nil || f.Close() != nil {
		return "", errState
	}
	const name = "agent.previous"
	return name, os.Rename(f.Name(), filepath.Join(dir, name))
}

// After a confirmed boot keep the active image and the separate previous
// binary. Never remove the immutable entrypoint or unrelated files.
func pruneAgentImages(dir string) {
	state, err := Read(dir)
	if err != nil || state.Active == nil || state.Pending != nil {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, item := range entries {
		hash, ok := strings.CutPrefix(item.Name(), "mmpanel-")
		if ok && item.Type().IsRegular() && hash != state.Active.Digest && digestRE.MatchString(hash) {
			_ = os.Remove(filepath.Join(dir, item.Name()))
		}
	}
}
