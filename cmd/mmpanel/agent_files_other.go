//go:build !linux

package main

import "os"

// File operations are never advertised outside Linux.
func privateAgentFile(s os.FileInfo) bool { return true }
