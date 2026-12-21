package main

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestTerminalSetupUser(t *testing.T) {
	lookup := func(name string) (*user.User, error) {
		uid, ok := map[string]string{"ops": "1000", "root": "0", "alias": "0", "service": "999", "nobody": "65534"}[name]
		if !ok {
			return nil, errors.New("no such user")
		}
		return &user.User{Username: name, Uid: uid}, nil
	}
	if got, err := terminalSetupUser([]string{"--user", "ops"}, lookup); err != nil || got != "ops" {
		t.Fatalf("valid account refused: %s %v", got, err)
	}
	for _, args := range [][]string{
		nil, {"--user"}, {"--user", "ops", "--user", "root"}, {"--host", "ops"}, {"--user", "root"},
		{"--user", "alias"}, {"--user", "service"}, {"--user", "nobody"}, {"--user", "missing"},
		{"--user", "../ops"}, {"--user", "ops\n"},
	} {
		if _, err := terminalSetupUser(args, lookup); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

// The portable tests use only a temporary directory. Windows does not expose
// POSIX permission bits and no test needs to run as an actual administrator.
func terminalSetupFixture(t *testing.T) (*os.Root, string) {
	t.Helper()
	etc, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { etc.Close() })
	return etc, filepath.Base(localAgentTerminalDir)
}

func testSetupMode(fi os.FileInfo) bool {
	return runtime.GOOS == "windows" || fi.Mode() == os.ModeDir|0700 || fi.Mode() == 0600
}

func TestTerminalSetupReusesRestrictedIdentity(t *testing.T) {
	etc, dir := terminalSetupFixture(t)
	line, err := setupAgentTerminal(etc, "ops", testSetupMode)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(line, "\r\n") {
		t.Fatal("expected exactly one authorized_keys line")
	}
	pub, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || comment != "mmpanel-agent-terminal" ||
		strings.Join(opts, ",") != `from="127.0.0.1",restrict,pty` || len(rest) != 0 {
		t.Fatalf("unexpected public key or restrictions: %v", err)
	}
	account, err := etc.ReadFile(filepath.Join(dir, "user"))
	if err != nil || string(account) != "ops\n" {
		t.Fatal("unexpected account file")
	}
	path := filepath.Join(dir, "id_ed25519")
	identity, err := etc.ReadFile(path)
	if err != nil || !bytes.HasPrefix(identity, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		t.Fatal("missing OpenSSH identity")
	}
	signer, err := ssh.ParsePrivateKey(identity)
	if err != nil || !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
		t.Fatal("public line does not match on-disk identity")
	}
	if got, err := setupAgentTerminal(etc, "ops", testSetupMode); err != nil || got != line {
		t.Fatalf("second run must reuse the same identity: %v", err)
	}
	if _, err := setupAgentTerminal(etc, "other", testSetupMode); err == nil {
		t.Fatal("silently changed users")
	}
	if after, err := etc.ReadFile(path); err != nil || !bytes.Equal(after, identity) {
		t.Fatal("existing key changed")
	}
	if after, err := etc.ReadFile(filepath.Join(dir, "user")); err != nil || !bytes.Equal(after, account) {
		t.Fatal("existing user changed")
	}
	entries, err := os.ReadDir(filepath.Join(etc.Name(), dir))
	if err != nil || len(entries) != 2 {
		t.Fatal("expected only the private key and account")
	}
}

func TestTerminalSetupNeverOverwrites(t *testing.T) {
	for _, test := range []struct{ name, content string }{
		{"id_ed25519", "broken confidential key"},
		{"id_ed25519", strings.Repeat("x", 16<<10+1)},
		{"user", "another\n"},
		{"user", "ops\nops\n"},
		{"user", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			etc, dir := terminalSetupFixture(t)
			if err := etc.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, test.name)
			if err := etc.WriteFile(path, []byte(test.content), 0600); err != nil {
				t.Fatal(err)
			}
			line, err := setupAgentTerminal(etc, "ops", testSetupMode)
			if err == nil || line != "" || strings.Contains(err.Error(), "confidential") {
				t.Fatal("bad existing configuration must fail without disclosure")
			}
			if err := writeTerminalSetupFile(etc, path, []byte("new"), testSetupMode); !errors.Is(err, os.ErrExist) {
				t.Fatal("writer must refuse existing files")
			}
			got, err := etc.ReadFile(path)
			if err != nil || string(got) != test.content {
				t.Fatal("unexpected replacement")
			}
			entries, err := os.ReadDir(filepath.Join(etc.Name(), dir))
			if err != nil || len(entries) != 1 {
				t.Fatal("unexpected new files")
			}
		})
	}
}

func TestTerminalSetupRejectsUntrustedPaths(t *testing.T) {
	for _, target := range []string{".", "id_ed25519", "user"} {
		t.Run(target, func(t *testing.T) {
			etc, _ := terminalSetupFixture(t)
			if _, err := setupAgentTerminal(etc, "ops", testSetupMode); err != nil {
				t.Fatal(err)
			}
			trusted := func(fi os.FileInfo) bool {
				return !(target == "." && fi.IsDir() || target == fi.Name())
			}
			if line, err := setupAgentTerminal(etc, "ops", trusted); err == nil || line != "" {
				t.Fatal("untrusted path accepted")
			}
		})
	}
}

func TestTerminalSetupRejectsSymlinks(t *testing.T) {
	etc, dir := terminalSetupFixture(t)
	if err := etc.Mkdir("redirect", 0700); err != nil {
		t.Fatal(err)
	}
	if err := etc.Symlink("redirect", dir); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if line, err := setupAgentTerminal(etc, "ops", testSetupMode); err == nil || line != "" {
		t.Fatal("symlink to a configuration directory was accepted")
	}
}
