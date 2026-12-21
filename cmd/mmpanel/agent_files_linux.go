package main

import (
	"os"
	"syscall"
)

func privateAgentFile(s os.FileInfo) bool {
	stat, ok := s.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && s.Mode().Perm()&0077 == 0 && (s.IsDir() || stat.Nlink == 1)
}
