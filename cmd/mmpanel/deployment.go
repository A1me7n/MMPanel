package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"mmpanel/internal/api"
	"mmpanel/internal/xray"
)

// agentSession has one command reader. Keep only the last result, scoped to
// this runtime, even when a connection drops between apply and WriteJSON.
func (a *agentRuntime) rememberTask(id, version string, ok bool, msg string) {
	a.lastTask = nil
	if len(id) > 64 || len(version) != 16 || !strings.HasPrefix(id, "deploy-") {
		return
	}
	a.lastTask = &api.AgentDeploymentResult{ID: id, Version: version, OK: ok, Msg: msg}
}

func (a *agentRuntime) findTask(id, version string) *api.AgentDeploymentResult {
	if a.lastTask != nil && a.lastTask.ID == id && a.lastTask.Version == version {
		return a.lastTask
	}
	return nil
}

var versionNumber = regexp.MustCompile(`\b[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}\b`)

// Fixed names and fixed version arguments only. For programs without a
// known read-only version operation, check the executable and report no version.
func deploymentComponent(name string) (api.DeploymentComponent, bool) {
	var c api.DeploymentComponent
	var arg string
	path := name
	switch name {
	case "xray", "sing-box":
		arg = "version"
	case "wg":
		arg = "--version"
	case "wg-quick":
	case "snell-server", "snell-server-v5", "shadow-tls":
		path = "/usr/local/bin/" + name
		if name == "shadow-tls" {
			arg = "--version"
		}
	default:
		return c, false
	}
	bin, err := exec.LookPath(path)
	if err != nil {
		return c, true
	}
	c.Installed = true
	if arg != "" {
		if raw, ok := runVPS(2*time.Second, bin, arg); ok {
			line, _, _ := strings.Cut(raw, "\n")
			c.Version = versionNumber.FindString(line)
		}
	}
	return c, true
}

func deploymentLocalTLS(certPath, keyPath string, names []string, now time.Time) string {
	for _, path := range []string{certPath, keyPath} {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			return "missing"
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return "invalid"
		}
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return "invalid"
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return "invalid"
	}
	for _, name := range names {
		if name != "" && leaf.VerifyHostname(name) != nil {
			return "invalid"
		}
	}
	return "valid"
}

func deploymentListeners(proc fs.FS, ports []api.DiagnosticPort) []string {
	states := make([]string, len(ports))
	sockets := make(map[api.DiagnosticPort]*socketStatus)
	known := make(map[string]bool)
	for _, p := range ports {
		if (p.Network != "tcp" && p.Network != "udp") || p.Port < 1 || p.Port > 65535 {
			return nil
		}
		sockets[p] = &socketStatus{}
		known[p.Network] = false
	}
	for net := range known {
		v4 := readSockets(proc, net, family4, sockets)
		v6 := readSockets(proc, net, family6, sockets)
		known[net] = v4 && v6
	}
	for i, p := range ports {
		s := sockets[p]
		switch {
		case s.external != 0 || s.loopback != 0:
			states[i] = "used"
		case known[p.Network]:
			states[i] = "free"
		default:
			states[i] = "unknown"
		}
	}
	return states
}

func (s agentServices) deploymentPreflight(req *api.PreflightRequest, xsvc, sbsvc string) *api.PreflightReport {
	if req == nil || len(req.Components) > 8 || len(req.Ports) > api.MaxPreflightPorts || len(req.LocalTLS) > api.MaxPreflightPorts {
		return nil
	}
	for _, name := range req.LocalTLS {
		if len(name) > 255 {
			return nil
		}
	}
	report := &api.PreflightReport{OS: runtime.GOOS, Arch: runtime.GOARCH, OpenRC: s.openRC, Components: map[string]api.DeploymentComponent{}}
	for _, name := range req.Components {
		if _, dup := report.Components[name]; dup {
			return nil
		}
		if s.openRC && (name == "snell-server" || name == "snell-server-v5" || name == "shadow-tls") {
			report.Components[name] = api.DeploymentComponent{}
			continue
		}
		c, ok := deploymentComponent(name)
		if !ok {
			return nil
		}
		// Alpine packages may install a binary and init script separately.
		// Keep older panels from reporting a binary alone as deployable.
		if s.openRC && c.Installed && (name == "xray" || name == "sing-box") {
			service := xsvc
			if name == "sing-box" {
				service = sbsvc
			}
			state := s.openRCStatus(service)
			if state != "active" && state != "inactive" && state != "failed" {
				c = api.DeploymentComponent{ServiceUnavailable: true}
			}
		}
		report.Components[name] = c
	}
	if len(req.LocalTLS) > 0 {
		report.Certificate = deploymentLocalTLS(xray.DefaultCertPath, xray.DefaultKeyPath, req.LocalTLS, time.Now())
	}
	report.Listeners = deploymentListeners(os.DirFS("/proc/net"), req.Ports)
	if report.Listeners == nil {
		return nil
	}
	return report
}
