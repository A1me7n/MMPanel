package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"mmpanel/internal/api"
)

type vpsManager struct {
	token      string
	locked     string
	run        func(...string) string
	addresses  func() []string
	service    func(bool) vpsService
	operations *serviceOperations
	terminal   func() *api.VPSTerminal
	listeners  func([]api.DiagnosticPort) []api.ListenerCheck
	owns       func(vpsService, api.VPSNode, string) bool
	pending    *ufwPlan
}

type vpsService struct {
	config, state string
	pid           int
}

type ufwPlan struct {
	nonce, action, address string
	node                   api.VPSNode
	expires                time.Time
	fingerprint            [32]byte
}

func (s agentServices) newVPSManager(wsURL, token, xcfg, xsvc, sbcfg, sbsvc string) *vpsManager {
	if runtime.GOOS != "linux" {
		return nil
	}
	m := &vpsManager{
		token: token,
		run:   func(args ...string) string { return vpsOutput("/usr/sbin/ufw", args...) },
		service: func(singbox bool) vpsService {
			cfg, svc := xcfg, xsvc
			if singbox {
				cfg, svc = sbcfg, sbsvc
			}
			if s.openRC {
				return vpsService{config: cfg, state: s.openRCStatus(svc)}
			}
			return vpsServiceStatus(cfg, svc)
		},
		addresses: vpsIPv4s, owns: ownsListener,
		listeners: func(ports []api.DiagnosticPort) []api.ListenerCheck {
			return inspectListeners(ports, os.DirFS("/proc/net"), func() firewallSnapshot { return firewallSnapshot{} })
		},
	}
	if s.openRC {
		// UFW writes require the listener to match systemd's MainPID.
		m.run = func(...string) string { return "" }
	}
	if !vpsSecure(wsURL) {
		m.locked = "transport"
	} else {
		m.terminal = localTerminal
		m.operations = newServiceOperations(xsvc, sbsvc, s.openRC)
		if s.openRC || os.Getenv("MMP_ALLOW_UFW") != "1" || os.Geteuid() != 0 {
			m.locked = "disabled"
		}
	}
	return m
}

func vpsSecure(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "wss" || (u.Scheme == "ws" && ip.IsLoopback())
}

func vpsOutput(path string, args ...string) string {
	out, _ := runVPS(3*time.Second, path, args...)
	return out
}

// Only the local service configuration and validated values reach fixed
// executables. stdout is bounded and never forwarded to the controller.
func runVPS(timeout time.Duration, path string, args ...string) (string, bool) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		path = strings.TrimPrefix(path, "/usr")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var out firewallOutput
	cmd.Stdout = &out
	cmd.WaitDelay = 200 * time.Millisecond
	if cmd.Run() != nil {
		return "", false
	}
	return out.buf.String(), true
}

func vpsIPv4s() []string {
	var ips []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		ip := prefix.Addr()
		if err == nil && ip.Is4() && ip.IsGlobalUnicast() && !slices.Contains(ips, ip.String()) {
			ips = append(ips, ip.String())
		}
	}
	return ips
}

func vpsServiceStatus(cfg, svc string) vpsService {
	s := vpsService{config: cfg, state: "unknown"}
	out := vpsOutput("/usr/bin/systemctl", "show", "-p", "MainPID", "-p", "ActiveState", "-p", "LoadState", "--", svc)
	for field := range strings.FieldsSeq(out) {
		switch key, value, _ := strings.Cut(field, "="); key {
		case "MainPID":
			s.pid, _ = strconv.Atoi(value)
		case "LoadState":
			if value == "not-found" {
				s.state = "missing"
				return s
			}
		case "ActiveState":
			switch value {
			case "active", "inactive", "failed", "activating", "deactivating":
				s.state = value
			}
		}
	}
	return s
}

// Require the effective local config AND all matching IPv4 listening sockets
// to belong to that core's systemd MainPID, including nonstandard SSH ports.
func ownsListener(s vpsService, n api.VPSNode, address string) bool {
	if s.state != "active" || s.pid <= 1 {
		return false
	}
	f, err := os.Open(s.config)
	if err != nil {
		return false
	}
	defer f.Close()
	if !configuredListener(f, n) {
		return false
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() {
		return false
	}
	fdDir := fmt.Sprintf("/proc/%d/fd", s.pid)
	files, err := os.ReadDir(fdDir)
	if err != nil {
		return false
	}
	owner := &socketOwnership{target: ip, owned: map[string]bool{}}
	for _, fd := range files {
		target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err == nil && strings.HasPrefix(target, "socket:[") {
			owner.owned[target] = true
		}
	}
	sockets := map[api.DiagnosticPort]*socketStatus{n.DiagnosticPort: {ownership: owner}}
	proc := os.DirFS("/proc/net")
	return readSockets(proc, n.Network, family4, sockets) && readSockets(proc, n.Network, family6, sockets) && owner.matched && !owner.foreign
}

func configuredListener(r io.Reader, n api.VPSNode) bool {
	var cfg struct {
		Inbounds []struct {
			Protocol, Tag, Type string
			Port                int
			ListenPort          int `json:"listen_port"`
		}
	}
	data, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil || json.Unmarshal(data, &cfg) != nil {
		return false
	}
	for _, x := range cfg.Inbounds {
		if x.Tag != "in-"+n.Name {
			continue
		}
		if (x.Protocol == n.Protocol && x.Port == n.Port) || (x.Type == n.Protocol && x.ListenPort == n.Port) {
			return true
		}
	}
	return false
}

type socketOwnership struct {
	target           netip.Addr
	owned            map[string]bool
	matched, foreign bool
}

func (s *socketOwnership) observe(ip netip.Addr, fields []string) {
	if !ip.IsUnspecified() && ip.Unmap() != s.target {
		return
	}
	if len(fields) < 10 || !s.owned["socket:["+fields[9]+"]"] {
		s.foreign = true
		return
	}
	s.matched = true
}

// UFW comments are public. Bind the marker to this Agent and the exact rule.
// After token rotation an old marker is treated as an administrator's rule.
func (m *vpsManager) marker(addr string, p api.DiagnosticPort) string {
	mac := hmac.New(sha256.New, []byte(m.token))
	fmt.Fprintf(mac, "mmpanel-ufw-v1:%s:%s:%d", addr, p.Network, p.Port)
	return "mmpanel-" + hex.EncodeToString(mac.Sum(nil)[:16])
}

func (m *vpsManager) ownedRule(status, addr string, p api.DiagnosticPort) bool {
	expected := fmt.Sprintf("%s %d/%s ALLOW IN Anywhere", addr, p.Port, p.Network)
	count := 0
	for line := range strings.Lines(status) {
		body, note, _ := strings.Cut(line, "#")
		if strings.Join(strings.Fields(body), " ") != expected {
			continue
		}
		count++
		if strings.TrimSpace(note) != m.marker(addr, p) {
			return false
		}
	}
	return count == 1
}

func (m *vpsManager) rule(status, address string, p api.DiagnosticPort, fw firewallSnapshot) api.VPSRule {
	if address == "" || len(fw[family4]) != 1 {
		return api.VPSRule{State: "unknown"}
	}
	if m.ownedRule(status, address, p) {
		return api.VPSRule{State: "managed", Action: "revoke"}
	}
	switch fw[family4][0].check(p) {
	case "pass":
		return api.VPSRule{State: "allowed"}
	case "warn":
		return api.VPSRule{State: "default", Action: "allow"}
	case "fail":
		return api.VPSRule{State: "denied"}
	}
	return api.VPSRule{State: "unknown"}
}

func (m *vpsManager) inspect(req *api.VPSRequest) api.VPSReport {
	ips := m.addresses()
	if len(ips) > 64 {
		ips = nil
	}
	addr := req.Address
	if addr == "" && len(ips) == 1 {
		addr = ips[0]
	}
	if addr != "" && !slices.Contains(ips, addr) {
		return api.VPSReport{Error: "stale"}
	}
	r := api.VPSReport{Xray: m.service(false).state, SingBox: m.service(true).state, Addresses: ips, Address: addr, UFW: "unknown", Lock: m.locked}
	if m.terminal != nil {
		r.Terminal = m.terminal()
	}
	if m.operations != nil {
		r.ServiceLogs = !m.operations.openRC
		r.ServiceControl = m.operations.control
	}
	status := m.run("status", "verbose")
	switch {
	case strings.HasPrefix(status, "Status: active\n"):
		r.UFW = "active"
	case strings.HasPrefix(status, "Status: inactive\n"):
		r.UFW = "inactive"
	}
	fw := parseUFWFor(status, addr)
	ports := make([]api.DiagnosticPort, 0, len(req.Nodes))
	for _, n := range req.Nodes {
		ports = append(ports, n.DiagnosticPort)
	}
	checks := m.listeners(ports)
	if len(checks) != len(ports) {
		return api.VPSReport{Error: "stale"}
	}
	for i, n := range req.Nodes {
		rule := api.VPSRule{State: "unknown"}
		if r.UFW == "active" {
			rule = m.rule(status, addr, n.DiagnosticPort, fw)
		}
		rule.Listening = checks[i].Listening
		if !n.Manageable() || rule.Listening != "pass" || m.locked != "" {
			rule.Action = ""
		}
		r.Rules = append(r.Rules, rule)
	}
	return r
}

func (m *vpsManager) handle(req *api.VPSRequest) api.VPSReport {
	locked := api.VPSReport{Error: "locked"}
	stale := api.VPSReport{Error: "stale"}
	if m == nil || req == nil || len(req.Nodes) > 64 {
		return locked
	}
	if req.Mode == "inspect" {
		return m.inspect(req)
	}
	if req.Mode == "service" || req.Mode == "terminal" {
		if m.token == "" || m.locked == "transport" {
			return locked
		}
		if req.Mode == "service" {
			return m.handleService(req)
		}
		if m.terminal != nil {
			return api.VPSReport{Terminal: m.terminal()}
		}
		return api.VPSReport{Error: "unsupported"}
	}
	if m.locked != "" || m.token == "" {
		return locked
	}
	var plan *ufwPlan
	switch req.Mode {
	case "preview":
		if len(req.Nodes) != 1 {
			return locked
		}
		plan = &ufwPlan{nonce: rand.Text(), expires: time.Now().Add(2 * time.Minute), action: req.Action, address: req.Address, node: req.Nodes[0]}
	case "apply":
		plan = m.pending
		m.pending = nil
		if plan == nil || plan.nonce != req.Nonce || time.Now().After(plan.expires) {
			return stale
		}
	default:
		return locked
	}
	n, addr := plan.node, plan.address
	ip, err := netip.ParseAddr(addr)
	if !n.Manageable() || (plan.action != "allow" && plan.action != "revoke") || err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !slices.Contains(m.addresses(), addr) {
		return locked
	}
	singbox := n.Protocol == "hysteria2" || n.Protocol == "tuic" || n.Protocol == "anytls"
	if !m.owns(m.service(singbox), n, addr) {
		return api.VPSReport{Error: "listener"}
	}
	status := m.run("status", "verbose")
	if !strings.HasPrefix(status, "Status: active\n") {
		return locked
	}
	if m.rule(status, addr, n.DiagnosticPort, parseUFWFor(status, addr)).Action != plan.action {
		return stale
	}
	digest := sha256.Sum256([]byte(status))
	if req.Mode == "preview" {
		plan.fingerprint = digest
		m.pending = plan
		return api.VPSReport{Nonce: plan.nonce}
	}
	if digest != plan.fingerprint || time.Now().After(plan.expires) {
		return stale
	}
	// Never delete by mutable UFW line number. Only remove the exact signed
	// rule, after re-reading and checking its complete UFW status snapshot.
	args := []string{"allow", "in", "proto", n.Network, "from", "any", "to", addr, "port", strconv.Itoa(n.Port)}
	if plan.action == "revoke" {
		args = append([]string{"delete"}, args...)
	} else {
		args = append(args, "comment", m.marker(addr, n.DiagnosticPort))
	}
	result := m.run(args...)
	after := m.run("status", "verbose")
	if result == "" || !strings.HasPrefix(after, "Status: active\n") || (plan.action == "allow") != m.ownedRule(after, addr, n.DiagnosticPort) {
		return api.VPSReport{Error: "unverified"}
	}
	return api.VPSReport{}
}
