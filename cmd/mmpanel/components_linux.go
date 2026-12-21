package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"mmpanel/internal/api"
	"mmpanel/internal/update"
)

func componentWritesAllowed(wsURL string) bool {
	return os.Geteuid() == 0 && os.Getenv("MMP_ALLOW_COMPONENTS") == "1" &&
		strings.HasPrefix(wsURL, "wss://") && vpsSecure(wsURL) && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}

func trustedComponentPath(path string) bool {
	for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
		if !localTerminalDirTrusted(dir, false) {
			return false
		}
	}
	info, err := os.Lstat(path)
	return os.IsNotExist(err) || err == nil && info.Mode().IsRegular() && localTerminalTrusted(info) && info.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0
}

func coreFile(path string) []byte {
	if !trustedComponentPath(path) {
		return nil
	}
	return localTerminalFile(path, 192<<20, false)
}

func coreCommand(timeout time.Duration, bin string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C"}
	var out firewallOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return "", false
	}
	return out.buf.String(), true
}

var coreIdentity = regexp.MustCompile(`^(Xray |sing-box version )([0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8})(?:\s|$)`)

func coreProgramVersion(bin, name string) string {
	out, ok := coreCommand(3*time.Second, bin, "version")
	fields := coreIdentity.FindStringSubmatch(out)
	if !ok || len(fields) != 3 || (name == "xray") != (fields[1] == "Xray ") {
		return ""
	}
	return fields[2]
}

func serviceUsesCore(name, bin, cfg string) bool {
	out, ok := coreCommand(3*time.Second, "/usr/bin/systemctl", "show", "-p", "ExecStart", "--value", "--", name)
	if !ok || strings.Count(out, "argv[]=") != 1 {
		return false
	}
	for _, flag := range []string{"-c", "-config"} {
		if strings.Contains(out, "argv[]="+bin+" run "+flag+" "+cfg+" ;") {
			return true
		}
	}
	return false
}

func activeCore(name, bin, cfg string) bool {
	s := vpsServiceStatus(cfg, name)
	if s.state != "active" || s.pid < 2 {
		return false
	}
	loaded, err := os.Stat(fmt.Sprintf("/proc/%d/exe", s.pid))
	expected, e := os.Stat(bin)
	return err == nil && e == nil && os.SameFile(loaded, expected)
}

func coreConfigCheck(name, bin, cfg string) bool {
	if _, err := os.Lstat(cfg); os.IsNotExist(err) {
		return true
	}
	if f, err := os.Lstat(cfg); err != nil || !f.Mode().IsRegular() || f.Size() > 16<<20 {
		return false
	}
	args := []string{"check", "-c", cfg}
	if name == "xray" {
		args = []string{"run", "-test", "-c", cfg}
	}
	_, ok := coreCommand(10*time.Second, bin, args...)
	return ok
}

func inspectCore(name, bin, cfg, svc, unit string) api.ComponentStatus {
	s := api.ComponentStatus{Name: name, Arch: runtime.GOARCH, Config: "unchecked", Service: "unknown"}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		s.Reason = "platform"
		return s
	}
	if svc != name || cfg != "/usr/local/etc/"+name+"/config.json" ||
		bin != "/usr/local/bin/"+name && bin != "/usr/bin/"+name {
		s.Reason = "custom"
		return s
	}
	for _, path := range []string{bin, bin + ".mmpanel-prev", bin + ".mmpanel-prev.sha256", unit, "/usr/bin/systemctl"} {
		if !trustedComponentPath(path) {
			s.Reason = "unsafe"
			return s
		}
	}
	s.Service = vpsServiceStatus(cfg, svc).state
	if s.Service != "active" && s.Service != "inactive" && s.Service != "failed" && s.Service != "missing" {
		s.Service, s.Reason = "unknown", "service"
		return s
	}
	if _, err := os.Lstat(cfg); os.IsNotExist(err) {
		s.Config = "missing"
	}
	if _, err := os.Lstat(bin); !os.IsNotExist(err) {
		data := coreFile(bin)
		if !matchesCoreArchitecture(data, runtime.GOARCH) {
			s.Reason = "platform"
			return s
		}
		version := coreProgramVersion(bin, name)
		if version == "" {
			s.Reason = "version"
			return s
		}
		s.Version, s.Digest = version, coreDigest(data)
		if s.Config != "missing" {
			if coreConfigCheck(name, bin, cfg) {
				s.Config = "valid"
			} else {
				s.Config = "invalid"
			}
		}
	}
	if s.Service != "missing" && !serviceUsesCore(name, bin, cfg) || s.Service == "active" && !activeCore(name, bin, cfg) {
		s.Reason = "service"
		return s
	}
	if s.Service == "active" && s.Config != "valid" {
		s.Reason = "config"
		return s
	}
	prev := bin + ".mmpanel-prev"
	if _, err := os.Lstat(prev); !os.IsNotExist(err) {
		old := coreFile(prev)
		digest := coreDigest(old)
		if s.Version == "" || !matchesCoreArchitecture(old, runtime.GOARCH) || digest != string(localTerminalFile(prev+".sha256", 64, false)) {
			s.Reason = "backup"
			return s
		}
		version := coreProgramVersion(prev, name)
		if version == "" {
			s.Reason = "backup"
			return s
		}
		s.Previous, s.PreviousDigest = version, digest
	}
	return s
}

func handleComponent(req *api.ComponentRequest, wsURL, xcfg, xsvc, scfg, ssvc string) (api.ComponentStatus, string) {
	if req == nil || !req.Valid() {
		return api.ComponentStatus{}, "stale"
	}
	name := req.Name
	cfg, svc := xcfg, xsvc
	if name == "sing-box" {
		cfg, svc = scfg, ssvc
	}
	bin, err := exec.LookPath(name)
	if err != nil {
		bin = "/usr/local/bin/" + name
	}
	unit := "/etc/systemd/system/" + name + ".service"
	h := componentSwitch{bin: bin, unit: unit, config: cfg}
	h.current = func() api.ComponentStatus { return inspectCore(name, bin, cfg, svc, unit) }
	current := h.current()
	if req.Mode == "status" {
		return current, ""
	}
	if !componentWritesAllowed(wsURL) || req.Before != current || current.Reason != "" {
		return current, "stale"
	}
	var candidate []byte
	if req.Mode == "rollback" {
		candidate = coreFile(bin + ".mmpanel-prev")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		candidate, err = (update.Source{}).ComponentBinary(ctx, req.Image)
		if err != nil {
			return current, "package"
		}
	}
	if !matchesCoreArchitecture(candidate, runtime.GOARCH) {
		return current, "package"
	}
	h.version = func(path string) string { return coreProgramVersion(path, name) }
	h.validate = func(path string) bool { return coreConfigCheck(name, path, cfg) }
	h.service = func(op string) bool {
		args := []string{"daemon-reload"}
		if op == "restart" {
			args = []string{"restart", "--", name}
		}
		_, ok := coreCommand(15*time.Second, "/usr/bin/systemctl", args...)
		return ok
	}
	h.verified = func() bool {
		time.Sleep(time.Second)
		return activeCore(name, bin, cfg)
	}
	return h.install(*req, candidate, coreFile(bin))
}
