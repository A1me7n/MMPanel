package api

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type VPSTerminal struct {
	Fingerprint string   `json:"fingerprint"`
	Port        int      `json:"port"`
	Addresses   []string `json:"addresses,omitempty"`
}

func (t *VPSTerminal) valid() bool {
	if t == nil || t.Port < 1 || t.Port > 65535 || len(t.Addresses) > 64 || len(t.Fingerprint) != 50 || !strings.HasPrefix(t.Fingerprint, "SHA256:") {
		return false
	}
	b, err := base64.RawStdEncoding.Strict().DecodeString(t.Fingerprint[7:])
	return err == nil && len(b) == 32
}

func (t *VPSTerminal) target(ips []netip.Addr) netip.AddrPort {
	if t.valid() {
		for _, ip := range ips {
			if sourcePublic(ip) && slices.Contains(t.Addresses, ip.String()) {
				return netip.AddrPortFrom(ip, uint16(t.Port))
			}
		}
	}
	return netip.AddrPort{}
}

// Kept on the current Agent connection. Never contains SSH or panel credentials.
type terminalTicket struct {
	id, user, address, fingerprint string
	agentUser                      string
	permissionEpoch                string
	target                         netip.AddrPort
	session                        [32]byte
	expires                        time.Time
}

var agentLoginName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)

func (c *agentConn) initTerminal(secure bool) {
	name := c.ops.TerminalUser
	if !secure || !c.canManageVPS || c.readOnly() || !agentLoginName.MatchString(name) || name == "root" {
		c.ops.TerminalUser = ""
		c.terminalRef = ""
		return
	}
	// Bind the user's confirmation to the exact Agent connection shown by GET.
	c.terminalRef = rand.Text()
}

func (t *terminalTicket) detail(id int64) string {
	if t.agentUser != "" {
		return fmt.Sprintf("VPS %d · Agent SSH · %s", id, t.agentUser)
	}
	return fmt.Sprintf("VPS %d · SSH", id)
}

func terminalOrigin(r *http.Request) bool {
	cookie, err := r.Cookie("mmp_s")
	return err == nil && cookie.Value != "" && r.Header.Get("Authorization") == "" && vpsOrigin(r)
}

// Called with vpsMu held. A ticket authorizes exactly one transport. The
// direct path pins a public IP and host key, the Agent path a local account.
func (a *API) hTerminalTicket(w http.ResponseWriter, r *http.Request, c *agentConn, permissionEpoch string) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址在面板内打开终端")
		return
	}
	var req struct {
		Fingerprint, Password, Code string
		Port                        int
		Mode, Ref                   string
		Confirm                     bool
	}
	if !decodeVPS(w, r, &req) {
		return
	}
	switch req.Mode {
	case "agent":
		if !req.Confirm || req.Ref == "" || req.Fingerprint != "" || req.Port != 0 {
			writeErr(w, 400, "请确认使用当前 Agent 授权的本机账户")
			return
		}
	case "":
		if req.Ref != "" || req.Confirm {
			writeErr(w, 400, "请重新选择终端连接方式")
			return
		}
	default:
		writeErr(w, 400, "不支持的终端连接方式")
		return
	}
	user, ok := a.confirmAdmin(w, r, req.Password, req.Code, "terminal")
	if !ok {
		return
	}
	c.terminalTicket = nil
	const stale = "服务器连接、SSH 端口或主机指纹发生变化，请刷新并重新核对"
	server, err := a.st.GetServer(c.srvID)
	if err != nil || server == nil || a.hub.Get(c.srvID) != c || c.readOnly() {
		writeErr(w, 409, stale)
		return
	}
	ticket := &terminalTicket{id: rand.Text(), user: user, address: server.Address, session: firewallSession(r), permissionEpoch: permissionEpoch}
	if req.Mode == "agent" {
		if c.ops.TerminalUser == "" || c.terminalRef != req.Ref {
			writeErr(w, 409, "Agent 连接或终端授权已变化，请刷新并重新确认账户")
			return
		}
		ticket.agentUser = c.ops.TerminalUser
	} else {
		info, msg := c.requestVPS(r.Context(), VPSRequest{Mode: "terminal"})
		if msg != "" {
			writeErr(w, 409, msg)
			return
		}
		t := info.Terminal
		if !t.valid() || t.Fingerprint != req.Fingerprint || t.Port != req.Port {
			writeErr(w, 409, stale)
			return
		}
		ticket.target = t.target(resolveEndpoint(r.Context(), server.Address, server.Address).ips)
		if !ticket.target.IsValid() {
			writeErr(w, 409, "请将服务器地址设为 VPS 本机网卡上的公网 IP 或直连域名。内网、NAT 和 CDN 地址无法核对")
			return
		}
		ticket.fingerprint = t.Fingerprint
	}
	if a.hub.Get(c.srvID) != c || r.Context().Err() != nil {
		writeErr(w, 409, stale)
		return
	}
	ticket.expires = time.Now().Add(30 * time.Second)
	c.terminalTicket = ticket
	a.st.AddSecurityEvent(clientIP(r), "terminal_requested", user, ticket.detail(c.srvID))
	writeJSON(w, map[string]any{"ok": true, "ticket": ticket.id})
}

func (c *agentConn) takeTerminalTicket(r *http.Request) *terminalTicket {
	if !c.vpsMu.TryLock() {
		return nil
	}
	defer c.vpsMu.Unlock()
	t := c.terminalTicket
	if t == nil || t.session != firewallSession(r) || !time.Now().Before(t.expires) {
		return nil
	}
	c.terminalTicket = nil
	return t
}

func (a *API) hTerminal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !terminalOrigin(r) || !websocket.IsWebSocketUpgrade(r) {
		writeErr(w, 403, "需要面板同源的安全终端连接")
		return
	}
	id := idParam(r)
	c := a.hub.Get(id)
	if c == nil || c.readOnly() || !c.canManageVPS || a.updating.Load() {
		writeErr(w, 409, "需要在线的完整管理 Agent")
		return
	}
	if !a.terminals.start(id) {
		writeErr(w, 429, "终端已达连接上限")
		return
	}
	defer a.terminals.end(id)
	t := c.takeTerminalTicket(r)
	if t == nil {
		writeErr(w, 403, "终端授权已失效，请重新验证")
		return
	}
	allowed := func() bool {
		p, err := a.st.AgentPermissions(id)
		return err == nil && p.Terminal && p.TerminalEpoch == t.permissionEpoch
	}
	if !allowed() {
		writeErr(w, 403, "浏览器终端权限已关闭或变更，请重新验证")
		return
	}
	up := websocket.Upgrader{CheckOrigin: terminalOrigin, HandshakeTimeout: 5 * time.Second}
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	cookie, _ := r.Cookie("mmp_s")
	valid := func() bool {
		if a.hub.Get(id) != c || c.readOnly() || a.updating.Load() || !allowed() || !a.allowlistRequestAllowed(r) {
			return false
		}
		server, err := a.st.GetServer(id)
		_, ok := a.st.CheckSession(cookie.Value)
		return ok && err == nil && server != nil && server.Address == t.address
	}
	ip := clientIP(r)
	detail := t.detail(id)
	event := "terminal_failed"
	opened := func() {
		event = "terminal_closed"
		a.st.AddSecurityEvent(ip, "terminal_opened", t.user, detail)
	}
	var message string
	if t.agentUser != "" {
		message = c.serveAgentTerminal(ws, t, valid, opened)
	} else {
		message = serveTerminal(ws, t, valid, opened, func() (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(r.Context(), "tcp", t.target.String())
		})
	}
	a.st.AddSecurityEvent(ip, event, t.user, detail)
	_ = ws.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = ws.WriteJSON(map[string]string{"closed": message})
}
