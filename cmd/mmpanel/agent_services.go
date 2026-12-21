package main

import (
	"errors"
	"io/fs"
	"regexp"
	"strings"
)

const rcService = "/sbin/rc-service"

// Detect once per Agent process. An installed rc-service binary alone does
// not imply that OpenRC is the running service manager.
func usesOpenRC(root fs.FS) bool {
	if _, err := fs.Stat(root, "run/systemd/system"); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if _, err := fs.Stat(root, "run/openrc/softlevel"); err != nil {
		return false
	}
	info, err := fs.Stat(root, "sbin/rc-service")
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

func defaultCoreConfig(root fs.FS, name string, openRC bool) string {
	path := "etc/" + name + "/config.json"
	legacy := "usr/local/" + path
	if !openRC {
		return "/" + legacy
	}
	// Prefer the distribution's /etc tree, but keep an existing local
	// installation when that is the only configuration on this host.
	if _, err := fs.Stat(root, path); errors.Is(err, fs.ErrNotExist) {
		if _, err := fs.Stat(root, legacy); err == nil {
			return "/" + legacy
		}
	}
	return "/" + path
}

type agentServices struct {
	openRC bool
	run    runCommand
}

var rcName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func (s agentServices) openRCStatus(service string) string {
	name := strings.TrimSuffix(service, ".service")
	if !rcName.MatchString(name) {
		return "unknown"
	}
	if err := s.run(rcService, "-e", name); err != nil {
		if e, ok := err.(interface{ ExitCode() int }); ok && e.ExitCode() == 1 {
			return "missing"
		}
		return "unknown"
	}
	// openrc-run status returns a distinct code for each state. Never
	// parse localized text or assume a timeout means a stopped service.
	err := s.run(rcService, name, "status")
	if err == nil {
		return "active"
	}
	if e, ok := err.(interface{ ExitCode() int }); ok {
		switch e.ExitCode() {
		case 3, 16:
			return "inactive"
		case 4:
			return "deactivating"
		case 8:
			return "activating"
		case 32:
			return "failed"
		}
	}
	return "unknown"
}

func (s agentServices) isActive(service string) bool {
	if s.openRC {
		return s.openRCStatus(service) == "active"
	}
	return s.run("systemctl", "is-active", "--quiet", service) == nil
}

func (s agentServices) change(service, action string) bool {
	if s.openRC {
		name := strings.TrimSuffix(service, ".service")
		return rcName.MatchString(name) && s.run(rcService, name, action) == nil
	}
	return s.run("systemctl", action, service) == nil
}
