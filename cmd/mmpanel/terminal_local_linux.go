package main

import (
	"io"
	"os"
	"os/user"
	"strings"
	"syscall"
)

// Every ancestor of the two fixed file locations must be a real directory
// owned by root. Reject links and any path writable by another user.
func localTerminalTrusted(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0022 == 0
}

func localTerminalDirTrusted(path string, private bool) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir() && localTerminalTrusted(fi) && (!private || fi.Mode() == os.ModeDir|0700)
}

func localTerminalFile(path string, max int64, private bool) []byte {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > max || !localTerminalTrusted(fi) {
		return nil
	}
	if private && (fi.Sys().(*syscall.Stat_t).Nlink != 1 || fi.Mode() != 0600) {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != fi.Size() {
		clear(raw)
		return nil
	}
	return raw
}

func loadLocalAgentSSH() *localAgentSSH {
	name, configured := os.LookupEnv("MMPANEL_AGENT_TERMINAL_USER")
	if os.Geteuid() != 0 || configured && (name == "" || name == "0") {
		return nil
	}
	if !localTerminalDirTrusted("/etc", false) || !localTerminalDirTrusted(localAgentTerminalDir, true) || !localTerminalDirTrusted("/etc/ssh", false) {
		return nil
	}
	if !configured {
		name = strings.TrimSuffix(string(localTerminalFile(localAgentTerminalDir+"/user", 65, true)), "\n")
	}
	if !localAgentUsername.MatchString(name) {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil || u.Username != name || !validLocalAgentUser(name, u.Uid) {
		return nil
	}
	host := localTerminalFile("/etc/ssh/ssh_host_ed25519_key.pub", 4096, false)
	if host == nil {
		return nil
	}
	private := localTerminalFile(localAgentTerminalDir+"/id_ed25519", 16<<10, true)
	if private == nil {
		return nil
	}
	defer clear(private)
	return parseLocalAgentSSH(u, os.Getenv("MMP_SSH_PORT"), private, host)
}
