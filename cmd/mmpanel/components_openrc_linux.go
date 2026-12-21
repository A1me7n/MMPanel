package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// OpenRC init scripts are executable shell programs. Only manage the exact
// template we install. Do not execute a vendor script just to discover whether
// it is safe to replace the executable it starts.
func (s agentServices) inspectOpenRCService(name string, h componentSwitch) (state, reason string) {
	if h.bin != "/usr/local/bin/"+name || h.unit != "/etc/init.d/"+name || h.config != "/etc/"+name+"/config.json" {
		return "unknown", "custom"
	}
	for _, path := range []string{"/usr/bin/" + name, "/usr/sbin/" + name} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return "unknown", "custom"
		}
	}
	overrides, err := filepath.Glob("/etc/conf.d/" + name + ".*")
	if _, e := os.Lstat("/etc/conf.d/" + name); !os.IsNotExist(e) || err != nil || len(overrides) != 0 {
		return "unknown", "custom"
	}
	if _, err := os.Lstat(filepath.Dir(h.config)); !os.IsNotExist(err) && !trustedComponentPath(h.config) {
		return "unknown", "unsafe"
	}
	if _, err := os.Stat("/sbin/openrc-run"); err != nil {
		return "unknown", "platform"
	}
	if _, err := os.Stat("/sbin/supervise-daemon"); err != nil {
		return "unknown", "platform"
	}
	info, unitErr := os.Lstat(h.unit)
	_, binErr := os.Lstat(h.bin)
	if os.IsNotExist(unitErr) {
		if !os.IsNotExist(binErr) || s.openRCStatus(name) != "missing" {
			return "unknown", "custom"
		}
		return "missing", ""
	}
	want, mode := h.definition(name, true)
	if unitErr != nil || binErr != nil || info.Mode() != mode || string(localTerminalFile(h.unit, 4096, false)) != want {
		return "unknown", "custom"
	}
	state = s.openRCStatus(name)
	if state == "missing" {
		return "unknown", "service"
	}
	return state, ""
}

func (s agentServices) coreRunning(name, bin, cfg string) bool {
	if !s.openRC {
		return activeCore(name, bin, cfg)
	}
	if s.openRCStatus(name) != "active" {
		return false
	}
	// The pidfile belongs to supervise-daemon. OpenRC may still report
	// "started" while it is waiting to respawn a failed child.
	raw := localTerminalFile("/run/mmpanel-"+name+".pid", 32, false)
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid < 2 {
		return false
	}
	return supervisedCore("/proc", pid, bin, cfg)
}

// Match both parentage and the running inode. After a failed restart the old
// process may still be alive under the same name and with the same arguments.
func supervisedCore(proc string, pid int, bin, cfg string) bool {
	file, err := os.Stat(bin)
	if err != nil {
		return false
	}
	entries, err := os.ReadDir(proc)
	if err != nil {
		return false
	}
	want := strings.Join([]string{bin, "run", "-c", cfg, ""}, "\x00")
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		dir := filepath.Join(proc, entry.Name())
		exe, err := os.Stat(filepath.Join(dir, "exe"))
		if err != nil || !os.SameFile(file, exe) {
			continue
		}
		cmd, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil || string(cmd) != want {
			continue
		}
		status, err := os.ReadFile(filepath.Join(dir, "status"))
		if err == nil && strings.Contains(string(status), "\nPPid:\t"+strconv.Itoa(pid)+"\n") {
			return true
		}
	}
	return false
}
