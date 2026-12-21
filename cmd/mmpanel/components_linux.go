package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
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

func openCoreFile(path string) (*os.File, int64) {
	if !trustedComponentPath(path) {
		return nil, 0
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !localTerminalTrusted(info) || info.Size() < 1 || info.Size() > 192<<20 {
		f.Close()
		return nil, 0
	}
	return f, info.Size()
}

func copyCore(path string) componentWriter {
	return func(dst io.Writer) error {
		f, size := openCoreFile(path)
		if f == nil {
			return os.ErrInvalid
		}
		defer f.Close()
		if n, err := io.Copy(dst, io.LimitReader(f, size+1)); err != nil || n != size {
			return os.ErrInvalid
		}
		return nil
	}
}

// Inspect the installed executable and backup without keeping extra copies
// of both images in memory while a replacement is staged.
func coreFingerprint(path string) string {
	f, size := openCoreFile(path)
	if f == nil {
		return ""
	}
	defer f.Close()
	if !coreELF(io.NewSectionReader(f, 0, size), runtime.GOARCH) {
		return ""
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, size+1)); err != nil || n != size {
		return ""
	}
	return fmt.Sprintf("%x", h.Sum(nil))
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

func (services agentServices) inspectCore(name, bin, cfg, svc, unit string) api.ComponentStatus {
	s := api.ComponentStatus{Name: name, Arch: runtime.GOARCH, Config: "unchecked", Service: "unknown", OpenRC: services.openRC}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		s.Reason = "platform"
		return s
	}
	if svc != name || !services.openRC && (cfg != "/usr/local/etc/"+name+"/config.json" ||
		bin != "/usr/local/bin/"+name && bin != "/usr/bin/"+name) {
		s.Reason = "custom"
		return s
	}
	for _, path := range []string{bin, bin + ".mmpanel-prev", bin + ".mmpanel-prev.sha256", unit} {
		if !trustedComponentPath(path) {
			s.Reason = "unsafe"
			return s
		}
	}
	if services.openRC {
		if name == "sing-box" {
			// The generic Linux archive may require glibc. Fail closed if
			// upstream doesn't provide a matching musl release for Alpine.
			_, err := os.Stat("/etc/alpine-release")
			s.Musl = err == nil
		}
		h := componentSwitch{bin: bin, unit: unit, config: cfg}
		s.Service, s.Reason = services.inspectOpenRCService(name, h)
		if s.Reason != "" {
			return s
		}
	} else {
		if !trustedComponentPath("/usr/bin/systemctl") {
			s.Reason = "unsafe"
			return s
		}
		s.Service = vpsServiceStatus(cfg, svc).state
	}
	if s.Service != "active" && s.Service != "inactive" && s.Service != "failed" && s.Service != "missing" {
		s.Service, s.Reason = "unknown", "service"
		return s
	}
	if _, err := os.Lstat(cfg); os.IsNotExist(err) {
		s.Config = "missing"
	}
	if _, err := os.Lstat(bin); !os.IsNotExist(err) {
		digest := coreFingerprint(bin)
		if digest == "" {
			s.Reason = "platform"
			return s
		}
		version := coreProgramVersion(bin, name)
		if version == "" {
			s.Reason = "version"
			return s
		}
		s.Version, s.Digest = version, digest
		if s.Config != "missing" {
			if coreConfigCheck(name, bin, cfg) {
				s.Config = "valid"
			} else {
				s.Config = "invalid"
			}
		}
	}
	if !services.openRC && s.Service != "missing" && !serviceUsesCore(name, bin, cfg) || s.Service == "active" && !services.coreRunning(name, bin, cfg) {
		s.Reason = "service"
		return s
	}
	if s.Service == "active" && s.Config != "valid" {
		s.Reason = "config"
		return s
	}
	prev := bin + ".mmpanel-prev"
	if _, err := os.Lstat(prev); !os.IsNotExist(err) {
		digest := coreFingerprint(prev)
		if s.Version == "" || digest == "" || digest != string(localTerminalFile(prev+".sha256", 64, false)) {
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

func (services agentServices) handleComponent(req *api.ComponentRequest, wsURL, xcfg, xsvc, scfg, ssvc string) (api.ComponentStatus, string) {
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
	if services.openRC {
		unit = "/etc/init.d/" + name
	}
	h := componentSwitch{bin: bin, unit: unit, config: cfg}
	h.current = func() api.ComponentStatus { return services.inspectCore(name, bin, cfg, svc, unit) }
	current := h.current()
	if req.Mode == "status" {
		return current, ""
	}
	if !componentWritesAllowed(wsURL) || req.Before != current || current.Reason != "" {
		return current, "stale"
	}
	var candidate, old componentWriter
	if current.Version != "" {
		old = copyCore(bin)
	}
	if req.Mode == "rollback" {
		candidate = copyCore(bin + ".mmpanel-prev")
	} else {
		candidate = func(dst io.Writer) error {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			return (update.Source{}).WriteComponent(ctx, req.Image, filepath.Dir(bin), dst)
		}
	}
	h.version = func(path string) string {
		f, size := openCoreFile(path)
		if f == nil {
			return ""
		}
		defer f.Close()
		if !coreELF(io.NewSectionReader(f, 0, size), runtime.GOARCH) {
			return ""
		}
		return coreProgramVersion(path, name)
	}
	h.validate = func(path string) bool { return coreConfigCheck(name, path, cfg) }
	h.service = func(op string) bool {
		if services.openRC {
			return op == "restart" && services.change(name, op)
		}
		args := []string{"daemon-reload"}
		if op == "restart" {
			args = []string{"restart", "--", name}
		}
		_, ok := coreCommand(15*time.Second, "/usr/bin/systemctl", args...)
		return ok
	}
	h.verified = func() bool {
		time.Sleep(time.Second)
		return services.coreRunning(name, bin, cfg)
	}
	return h.install(*req, candidate, old)
}
