package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalAgentTrustedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "user")
	if err := os.WriteFile(path, []byte("ops\n"), 0600); err != nil {
		t.Fatal(err)
	}
	trusted := os.Geteuid() == 0
	if localTerminalDirTrusted(dir, true) != trusted || (string(localTerminalFile(path, 4, true)) == "ops\n") != trusted {
		t.Fatal("unexpected ownership check")
	}
	if localTerminalFile(path, 3, true) != nil || localTerminalFile(dir, 64, true) != nil {
		t.Fatal("accepted oversized file or directory")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if localTerminalFile(path, 4, true) != nil || (localTerminalFile(path, 4, false) != nil) != trusted {
		t.Fatal("incorrect public/private file permissions")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "symlink")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if localTerminalFile(link, 4, true) != nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Link(path, filepath.Join(dir, "hardlink")); err != nil {
		t.Fatal(err)
	}
	if localTerminalFile(path, 4, true) != nil {
		t.Fatal("accepted hard-linked identity")
	}
	if err := os.Chmod(dir, 0775); err != nil {
		t.Fatal(err)
	}
	if localTerminalDirTrusted(dir, true) || localTerminalDirTrusted(dir, false) {
		t.Fatal("accepted group-writable directory")
	}
}
