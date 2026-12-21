package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

// Exercise the Linux metadata checks even when the test process is unprivileged.
func TestTerminalSetupLinuxPermissions(t *testing.T) {
	etc, dir := terminalSetupFixture(t)
	if _, err := setupAgentTerminal(etc, "ops", testSetupMode); err != nil {
		t.Fatal(err)
	}
	check := func(path string, trusted bool) {
		t.Helper()
		fi, err := etc.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		st.Uid = 0
		if terminalSetupTrusted(fi) != trusted {
			t.Fatalf("unexpected permissions for %s with mode %s", path, fi.Mode())
		}
		st.Uid = 1000
		if terminalSetupTrusted(fi) {
			t.Fatalf("accepted non-root owner for %s", path)
		}
	}
	key := filepath.Join(dir, "id_ed25519")
	account := filepath.Join(dir, "user")
	check(dir, true)
	check(key, true)
	check(account, true)
	if err := etc.Link(key, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	check(key, false)
	if err := etc.Chmod(account, 0644); err != nil {
		t.Fatal(err)
	}
	check(account, false)
	if err := etc.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	check(dir, false)
}
