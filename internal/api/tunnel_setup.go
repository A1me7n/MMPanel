package api

import (
	"context"
	"net/http"
	"strings"
	"time"
)

func (a *API) viaTunnelPanel(r *http.Request) bool {
	b := a.tunnel.Load().binding("panel")
	return b != nil && isTunnelRequest(r) && requestHostname(r) == b.Host
}

func (a *API) hInstallTunnel(w http.ResponseWriter, r *http.Request) {
	a.installTunnel(w, r, &a.connector)
}

type connectorInstaller interface {
	Status(dbPath, id string) managedStatus
	Install(ctx context.Context, dbPath, id, token string) error
}

func (a *API) installTunnel(w http.ResponseWriter, r *http.Request, connector connectorInstaller) {
	var req struct{ Confirm bool }
	if !cfDecode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "请确认安装主控专用连接器")
		return
	}
	if r.TLS == nil && !localAddress(r.RemoteAddr) && !isTunnelRequest(r) {
		writeErr(w, 403, "请从 HTTPS 或本机访问面板")
		return
	}
	if !cfWriteMu.TryLock() {
		writeErr(w, 409, "已有 Cloudflare 操作正在进行，请稍后刷新")
		return
	}
	defer cfWriteMu.Unlock()
	s := a.tunnel.Load()
	if s == nil {
		writeErr(w, 409, "请先创建专用 Tunnel")
		return
	}
	if _, err := a.tunnelOrigin(); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	managed := connector.Status(a.dbPath, s.Ref.ID)
	if !managed.Supported {
		writeErr(w, 409, managed.Problem)
		return
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	status, err := tunnelState(ctx, token, s.Ref)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if !managed.Installed && (status == "healthy" || status == "degraded") {
		writeErr(w, 409, "Tunnel 已有在线连接器，未重复安装。请先核对连接位置")
		return
	}
	if err = ensureTunnelConfig(ctx, token, s); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if status == "healthy" && managed.Running {
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	secret, err := tunnelConnectorToken(ctx, token, s.Ref)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	// Complete a confirmed install if a reverse proxy times out mid-download.
	install, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	if err = connector.Install(install, a.dbPath, s.Ref.ID, secret); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// Only a signed-in request received via the bound panel route proves that
// the operator can reach this controller without using its public IP.
func (a *API) hFinishTunnel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host    string
		Confirm bool
	}
	if !cfDecode(w, r, &req) {
		return
	}
	if !req.Confirm || req.Host == "" {
		writeErr(w, 400, "请确认面板域名及关闭 IP 入口")
		return
	}
	cfWriteMu.Lock()
	defer cfWriteMu.Unlock()
	a.bindingsMu.Lock()
	defer a.bindingsMu.Unlock()
	if !a.viaTunnelPanel(r) || req.Host != requestHostname(r) {
		writeErr(w, 403, "请通过已绑定的 Tunnel 面板域名登录后完成配置")
		return
	}
	l := a.listener.Load()
	if l == nil || !l.SetupHTTPS || l.restrict == nil || l.TLS || l.HTTPSAddress != "" {
		writeErr(w, 409, "主控入口已变化，请刷新页面")
		return
	}
	s := a.tunnel.Load()
	origin, err := a.tunnelOrigin()
	cert, readErr := a.st.ReadSetting("tls_cert_name")
	if err != nil || readErr != nil || cert != "" || s.binding("panel").Origin != origin {
		writeErr(w, 409, "面板监听或证书设置已变化，保留当前入口")
		return
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	health, err := tunnelState(ctx, token, s.Ref)
	if err != nil || health != "healthy" || ensureTunnelConfig(ctx, token, s) != nil {
		writeErr(w, 409, "Tunnel 尚未健康上线或路由不一致，保留当前入口")
		return
	}
	panel := s.binding("panel")
	dns, err := (tunnelChange{ZoneID: panel.ZoneID, Host: panel.Host}).lookup(ctx, token)
	if err != nil || dns == nil || dns.ID != panel.RecordID || dns.Type != "CNAME" ||
		!dns.Proxied || dns.Content != strings.ToLower(s.Ref.ID)+".cfargotunnel.com" {
		writeErr(w, 409, "面板 DNS 记录已变化或无法验证，保留当前入口")
		return
	}
	if r.Context().Err() != nil {
		return
	}
	pending := *l
	pending.restart, pending.restrict = nil, nil
	if !a.listener.CompareAndSwap(l, &pending) {
		writeErr(w, 409, "主控入口已变化，请刷新页面")
		return
	}
	if err := l.restrict(); err != nil {
		a.listener.CompareAndSwap(&pending, l)
		writeErr(w, 500, err.Error())
		return
	}
	a.st.AddSecurityEvent(clientIP(r), "tunnel_loopback", "", req.Host)
	writeJSON(w, map[string]any{"ok": true, "origin": origin})
}
