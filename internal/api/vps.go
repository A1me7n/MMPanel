package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// VPSNode is built solely from a successful deployment. No draft credentials,
// shell fragments, service names or paths are accepted in this protocol.
type VPSNode struct {
	ID       int64  `json:"inbound_id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	DiagnosticPort
}

func (n VPSNode) Manageable() bool {
	if n.ID <= 0 || n.Name == "" || n.Port < 1 || n.Port > 65535 || (n.Port < 1024 && n.Port != 443) {
		return false
	}
	switch n.Port {
	case 2222, 9090, 10085, 10086, 12889:
		return false
	}
	switch n.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls":
		return (n.Network == "tcp" || n.Network == "udp") && slices.Contains(listenerNetworks(n.Protocol), strings.ToUpper(n.Network))
	}
	return false
}

type VPSRequest struct {
	Mode    string    `json:"mode"`
	Service string    `json:"service,omitempty"`
	Nodes   []VPSNode `json:"nodes,omitempty"`
	Address string    `json:"address,omitempty"`
	Action  string    `json:"action,omitempty"`
	Nonce   string    `json:"nonce,omitempty"`
}

type VPSRule struct {
	Listening string `json:"listening"`
	State     string `json:"state"`
	Action    string `json:"action,omitempty"`
}

type VPSReport struct {
	Terminal          *VPSTerminal `json:"terminal,omitempty"`
	AgentTerminalUser string       `json:"agent_terminal_user,omitempty"`
	AgentTerminalRef  string       `json:"agent_terminal_ref,omitempty"`
	ServiceLogs       bool         `json:"service_logs,omitempty"`
	ServiceControl    bool         `json:"service_control,omitempty"`
	Logs              []VPSLog     `json:"logs,omitempty"`
	Xray              string       `json:"xray,omitempty"`
	SingBox           string       `json:"singbox,omitempty"`
	UFW               string       `json:"ufw,omitempty"`
	Lock              string       `json:"lock,omitempty"`
	Addresses         []string     `json:"addresses,omitempty"`
	Address           string       `json:"address,omitempty"`
	Rules             []VPSRule    `json:"rules,omitempty"`
	Nonce             string       `json:"nonce,omitempty"`
	Error             string       `json:"error,omitempty"`
}

type firewallPlan struct {
	permissionRevision                  string
	id, nonce, version, address, action string
	session                             [32]byte
	expires                             time.Time
	node                                VPSNode
}

func (a *API) registerVPSRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/servers/{id}/vps/permissions", a.auth(a.hAgentPermissions))
	m.HandleFunc("PUT /api/servers/{id}/vps/permissions", a.auth(a.hAgentPermissions))
	m.HandleFunc("GET /api/servers/{id}/vps/terminal", a.auth(a.hTerminal))
	for _, path := range []string{
		"GET /api/servers/{id}/vps",
		"POST /api/servers/{id}/vps/preview",
		"POST /api/servers/{id}/vps/apply",
		"POST /api/servers/{id}/vps/service",
		"POST /api/servers/{id}/vps/terminal",
	} {
		m.HandleFunc(path, a.auth(a.hVPS))
	}
}

func (c *agentConn) requestVPS(ctx context.Context, req VPSRequest) (*VPSReport, string) {
	id := rand.Text()
	ch := make(chan msgIn, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, id); c.mu.Unlock() }()
	const missing = "未收到有效的 Agent 回执，请刷新核对，勿重复提交"
	if err := c.write(msgOut{Type: "vps", ID: id, VPS: &req}); err != nil {
		return nil, missing
	}
	select {
	case <-ctx.Done():
		return nil, missing
	case <-time.After(16 * time.Second):
		return nil, missing
	case m := <-ch:
		if m.Type != "vps" || m.VPS == nil {
			return nil, missing
		}
		if !m.OK || m.VPS.Error != "" {
			switch m.VPS.Error {
			case "service":
				return nil, "无法确认服务操作结果，请刷新状态并在 VPS 核对日志，勿重复提交"
			case "journal":
				return nil, "无法读取服务日志，请核对 Agent 的 journalctl 权限"
			case "unsupported":
				return nil, "此 Agent 未提供此操作，请检查版本、服务名称、运行权限和安全连接"
			case "locked":
				return nil, "Agent 处于只读模式，请检查管理授权、连接和防火墙状态"
			case "listener":
				return nil, "未能确认对应内核独占此 IPv4 监听，请核对进程、节点配置和 SSH 端口"
			case "stale":
				return nil, "预览已过期或规则发生变化，请刷新并重新预览"
			case "unverified":
				return nil, "写入后未能验证规则，请在 VPS 核对 UFW，勿重复提交"
			}
			return nil, missing
		}
		return m.VPS, ""
	}
}

func vpsIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}

func firewallSession(r *http.Request) [32]byte {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if cookie, err := r.Cookie("mmp_s"); err == nil && cookie.Value != "" {
		token = cookie.Value
	}
	return sha256.Sum256([]byte(token))
}

func decodeVPS(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "请检查 VPS 请求格式")
		return false
	}
	return true
}

func (a *API) hVPS(w http.ResponseWriter, r *http.Request) {
	// ServeMux also routes HEAD to GET handlers. It must never enter a
	// mutation branch even when a client attaches a request body.
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	id := idParam(r)
	c := a.hub.Get(id)
	switch {
	case c == nil:
		writeErr(w, 409, "Agent 离线，连接恢复后可查看服务与防火墙")
		return
	case c.readOnly():
		writeErr(w, 409, "仅监控模式无法管理 VPS")
		return
	case !c.canManageVPS:
		writeErr(w, 409, "请升级这台 VPS 的 Linux 完整管理 Agent 至 0.15.0 或更高版本")
		return
	}
	if !c.vpsMu.TryLock() {
		writeErr(w, 409, "正在读取或核对 VPS 状态，请稍后重试")
		return
	}
	defer c.vpsMu.Unlock()
	var revision string
	if r.Method == http.MethodPost {
		item, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
		lock := item.(*sync.Mutex)
		if !lock.TryLock() {
			writeErr(w, 409, "该 VPS 正在部署，请完成后重新预览")
			return
		}
		defer lock.Unlock()
		permissions, ok := a.readAgentPermissions(w, id)
		if !ok {
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/terminal"):
			if !permissions.Terminal {
				writeErr(w, 403, "此 VPS 已关闭浏览器终端权限")
				return
			}
			a.hTerminalTicket(w, r, c, permissions.TerminalEpoch)
			return
		case strings.HasSuffix(r.URL.Path, "/service"):
			a.hService(w, r, c, permissions.Service)
			return
		case !permissions.Firewall:
			writeErr(w, 403, "此 VPS 已关闭防火墙写入权限")
			return
		}
		revision = permissions.Revision
	}
	p, err := a.serverConfig(id)
	if err != nil {
		writeErr(w, 500, "无法读取部署记录")
		return
	}
	version := ""
	nodes := []VPSNode{}
	if p.applied != nil {
		version = p.applied.Version
		for _, x := range p.applied.Inbounds {
			if !x.Enabled || x.ServerID != id {
				continue
			}
			for _, network := range listenerNetworks(x.Protocol) {
				nodes = append(nodes, VPSNode{ID: x.ID, Name: x.Name, Protocol: x.Protocol, DiagnosticPort: DiagnosticPort{Port: x.Port, Network: strings.ToLower(network)}})
			}
		}
	}
	// A deleted, superseded or disabled draft may still be active remotely.
	// Permit withdrawal of a verified rule in that case, never new exposure.
	eligible := func(n VPSNode, action string) bool {
		if !n.Manageable() || (action != "allow" && action != "revoke") {
			return false
		}
		if action == "revoke" {
			return true
		}
		hash := p.snapshot.Fingerprints[n.ID]
		return hash != "" && p.applied != nil && p.applied.Fingerprints[n.ID] == hash
	}
	if r.Method == http.MethodGet {
		addr := r.URL.Query().Get("address")
		if addr != "" && !vpsIPv4(addr) {
			writeErr(w, 400, "请输入本机 IPv4 地址")
			return
		}
		truncated := len(nodes) > 64
		nodes = nodes[:min(len(nodes), 64)]
		info, msg := c.requestVPS(r.Context(), VPSRequest{Mode: "inspect", Address: addr, Nodes: nodes})
		if msg != "" {
			writeErr(w, 502, msg)
			return
		}
		if len(info.Rules) != len(nodes) || len(info.Addresses) > 64 || info.Nonce != "" || (addr != "" && addr != info.Address) || (info.Address != "" && !slices.Contains(info.Addresses, info.Address)) {
			writeErr(w, 502, "VPS 状态不完整，请刷新")
			return
		}
		for _, ip := range info.Addresses {
			if !vpsIPv4(ip) {
				writeErr(w, 502, "VPS 地址无效")
				return
			}
		}
		permissions, ok := a.readAgentPermissions(w, id)
		if !ok {
			return
		}
		if !permissions.Firewall {
			info.Lock = "policy"
		}
		if !permissions.Service {
			info.ServiceControl = false
		}
		for i, rule := range info.Rules {
			if info.Lock != "" || info.UFW != "active" || info.Address == "" || !eligible(nodes[i], rule.Action) {
				info.Rules[i].Action = ""
			}
		}
		info.Logs = nil
		info.AgentTerminalUser, info.AgentTerminalRef = c.ops.TerminalUser, c.terminalRef
		if !permissions.Terminal {
			info.AgentTerminalUser, info.AgentTerminalRef, info.Terminal = "", "", nil
		}
		if info.Terminal.valid() {
			info.Terminal.Addresses = nil
		} else {
			info.Terminal = nil
		}
		writeJSON(w, map[string]any{"ok": true, "version": version, "nodes": nodes, "status": info, "permissions": permissions, "truncated": truncated, "secure": vpsScheme(r) != "", "totp": a.totpEnabled()})
		return
	}
	const stale = "预览已过期或部署已改变，请刷新并重新预览"
	if strings.HasSuffix(r.URL.Path, "/preview") {
		var req struct {
			ID                                int64 `json:"inbound_id"`
			Action, Network, Address, Version string
		}
		if !decodeVPS(w, r, &req) {
			return
		}
		if version == "" || req.Version != version {
			writeErr(w, 409, stale)
			return
		}
		idx := slices.IndexFunc(nodes, func(n VPSNode) bool { return n.ID == req.ID && n.Network == req.Network })
		if idx < 0 || !vpsIPv4(req.Address) || !eligible(nodes[idx], req.Action) {
			writeErr(w, 400, "请选择可管理的已部署节点、协议与本机 IPv4 地址")
			return
		}
		node := nodes[idx]
		info, msg := c.requestVPS(r.Context(), VPSRequest{Mode: "preview", Nodes: []VPSNode{node}, Address: req.Address, Action: req.Action})
		if msg != "" {
			writeErr(w, 409, msg)
			return
		}
		if len(info.Nonce) < 26 || len(info.Nonce) > 80 {
			writeErr(w, 502, "Agent 未返回有效预览")
			return
		}
		plan := &firewallPlan{id: rand.Text(), nonce: info.Nonce, version: version, session: firewallSession(r), expires: time.Now().Add(2 * time.Minute), node: node, address: req.Address, action: req.Action}
		plan.permissionRevision = revision
		c.firewallPlan = plan
		writeJSON(w, map[string]any{"ok": true, "id": plan.id, "node": node, "address": plan.address, "action": plan.action, "totp": a.totpEnabled()})
		return
	}
	var req struct{ ID, Password, Code string }
	if !decodeVPS(w, r, &req) {
		return
	}
	plan := c.firewallPlan
	if plan == nil || plan.permissionRevision != revision || req.ID != plan.id || plan.session != firewallSession(r) || time.Now().After(plan.expires) || plan.version != version || !slices.Contains(nodes, plan.node) || !eligible(plan.node, plan.action) {
		writeErr(w, 409, stale)
		return
	}
	user, ok := a.confirmAdmin(w, r, req.Password, req.Code, "firewall")
	if !ok {
		return
	}
	c.firewallPlan = nil
	if a.hub.Get(id) != c {
		writeErr(w, 409, stale)
		return
	}
	detail := fmt.Sprintf("VPS %d · %s · %s %s/%d", id, plan.action, plan.address, plan.node.Network, plan.node.Port)
	ip := clientIP(r)
	a.st.AddSecurityEvent(ip, "firewall_requested", user, detail)
	// After dispatch the operation can finish even if the browser disconnects.
	_, msg := c.requestVPS(context.Background(), VPSRequest{Mode: "apply", Nonce: plan.nonce})
	if msg != "" {
		a.st.AddSecurityEvent(ip, "firewall_unconfirmed", user, detail+" · "+msg)
		writeErr(w, 409, msg)
		return
	}
	a.st.AddSecurityEvent(ip, "firewall_verified", user, detail)
	writeJSON(w, map[string]any{"ok": true, "message": "已在本机 UFW 核验变更，公网可达性请另行体检"})
}
