package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const tunnelKey = "cf_managed_tunnel"

// Stored separately from the ordinary bindings: the existing HTTPS listener,
// renewal, rollback URL and installed Agents must keep using their old values.
type tunnelSettings struct {
	Ref      tunnelRef       `json:"tunnel"`
	Bindings []tunnelBinding `json:"bindings"`
}

type tunnelBinding struct {
	Kind     string    `json:"kind"`
	Host     string    `json:"host"`
	ZoneID   string    `json:"zone_id"`
	Origin   string    `json:"origin"`
	RecordID string    `json:"record_id"`
	Previous *cfRecord `json:"previous,omitempty"`
}

func (s *tunnelSettings) binding(kind string) *tunnelBinding {
	if s != nil {
		for i := range s.Bindings {
			if s.Bindings[i].Kind == kind {
				return &s.Bindings[i]
			}
		}
	}
	return nil
}

func (a *API) publishedURL(kind string) string {
	if b := a.tunnel.Load().binding(kind); b != nil {
		return "https://" + b.Host
	}
	if kind == "panel" {
		return a.st.GetSetting(panelBaseKey)
	}
	if kind == "sub" {
		return a.st.GetSetting(subBaseKey)
	}
	return ""
}

func tunnelHostname(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

func (a *API) tunnelOrigin() (string, error) {
	l := a.listener.Load()
	if l != nil && !l.TLS {
		if l.Loopback && localAddress(l.Address) {
			return "http://" + l.Address, nil
		}
		if local := setupLoopback(l.Address); local != "" && l.SetupHTTPS {
			return "http://" + local, nil
		}
	}
	return "", errors.New("Tunnel 需要本机 HTTP 回源。请检查主控监听地址和服务证书，独立 HTTPS 入口可以保留")
}

func (a *API) registerTunnelRoutes(m *http.ServeMux) {
	var state tunnelSettings
	if raw, err := a.st.ReadSetting(tunnelKey); err == nil && raw != "" && json.Unmarshal([]byte(raw), &state) == nil && validTunnelID(state.Ref.ID) {
		a.tunnel.Store(&state)
	}
	for route, handler := range map[string]http.HandlerFunc{
		"GET /api/cf/tunnel":          a.hTunnelStatus,
		"POST /api/cf/tunnel/create":  a.hCreateTunnel,
		"POST /api/cf/tunnel/install": a.hInstallTunnel,
		"POST /api/cf/tunnel/finish":  a.hFinishTunnel,
		"POST /api/cf/tunnel/token":   a.hTunnelToken,
		"POST /api/cf/tunnel/preview": a.hTunnelPlan,
		"POST /api/cf/tunnel/apply":   a.hTunnelPlan,
	} {
		m.Handle(route, a.auth(http.NewCrossOriginProtection().Handler(handler).ServeHTTP))
	}
}

func (a *API) saveTunnel(s *tunnelSettings) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err = a.st.SetSetting(tunnelKey, string(raw)); err == nil {
		a.tunnel.Store(s)
	}
	return err
}

func (a *API) hTunnelStatus(w http.ResponseWriter, r *http.Request) {
	token, err := a.st.ReadSetting("cf_api_token")
	if err != nil {
		writeErr(w, 500, "无法读取 Cloudflare 设置")
		return
	}
	origin, originErr := a.tunnelOrigin()
	problem := ""
	if originErr != nil {
		problem = originErr.Error()
	}
	bindings := []map[string]string{}
	out := map[string]any{"ok": true, "configured": token != "", "origin": origin, "tunnel": nil, "panel_url": a.publishedURL("panel"), "base_url": a.publishedURL("sub")}
	l := a.listener.Load()
	out["public_entry"] = l != nil && l.SetupHTTPS && l.restrict != nil
	out["loopback_only"] = l != nil && l.Loopback
	out["via_panel"] = a.viaTunnelPanel(r)
	id := ""
	if s := a.tunnel.Load(); s != nil {
		t := s.Ref
		id = t.ID
		status := "unknown"
		if token != "" {
			ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
			defer cancel()
			if live, e := tunnelState(ctx, token, t); e != nil {
				problem = e.Error()
			} else {
				status = live
			}
		} else {
			problem = "请重新连接 Cloudflare 以管理已创建的 Tunnel"
		}
		out["tunnel"] = map[string]string{"id": t.ID, "name": t.Name, "zone_id": t.ZoneID, "status": status}
		for _, b := range s.Bindings {
			if b.Origin != origin && problem == "" {
				problem = "主控监听地址已改变，请恢复原监听地址或解绑后重新绑定"
			}
			bindings = append(bindings, map[string]string{"kind": b.Kind, "host": b.Host, "zone_id": b.ZoneID})
		}
	} else if raw, e := a.st.ReadSetting(tunnelKey); e != nil || raw != "" {
		problem = "本地 Tunnel 记录异常，请先核对主控备份"
	}
	out["bindings"] = bindings
	managed := a.connector.Status(a.dbPath, id)
	out["managed"] = managed
	if id != "" && !managed.Installed {
		out["command"] = tunnelInstallCommand(id)
	}
	out["problem"] = problem
	writeJSON(w, out)
}

var tunnelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

func (a *API) hCreateTunnel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ZoneID  string `json:"zone_id"`
		Name    string `json:"name"`
		Confirm bool   `json:"confirm"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !req.Confirm || !tunnelName.MatchString(req.Name) || !cfID.MatchString(req.ZoneID) {
		writeErr(w, 400, "请选择区域并确认创建，名称需为 1 至 63 位英文、数字、短横线或下划线，以字母或数字开头")
		return
	}
	if _, err := a.tunnelOrigin(); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	cfWriteMu.Lock()
	defer cfWriteMu.Unlock()
	if raw, err := a.st.ReadSetting(tunnelKey); err != nil || raw != "" {
		writeErr(w, 409, "主控已有专用 Tunnel 或记录异常，请刷新后核对")
		return
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	zones, err := cfZones(ctx, token)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	found := false
	for _, z := range zones {
		if z.ID == req.ZoneID && z.Status == "active" && !z.Paused {
			found = true
			break
		}
	}
	if !found {
		writeErr(w, 400, "请选择已激活且未暂停的 Cloudflare 区域")
		return
	}
	account, err := tunnelAccount(ctx, token, req.ZoneID)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	t, err := createTunnel(ctx, token, account, req.ZoneID, req.Name)
	if err != nil {
		writeErr(w, 502, err.Error()+"。如遇超时，请先到 Cloudflare 核对是否已创建")
		return
	}
	s := &tunnelSettings{Ref: t}
	if err = a.saveTunnel(s); err != nil {
		writeErr(w, 500, "Cloudflare 已创建 Tunnel，但主控未能保存，请先到 Cloudflare 核对同名 Tunnel")
		return
	}
	// A dedicated, newly created tunnel has no published hostnames. Initialize
	// a deny-all config before issuing any connector credential.
	if err = putTunnelConfig(ctx, token, t, s.ingress()); err != nil {
		writeErr(w, 502, "专用 Tunnel 已创建并保存，初始化未确认。请刷新后核对权限，勿重复创建。"+err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hTunnelToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "请确认读取连接令牌")
		return
	}
	if r.TLS == nil && !isTunnelRequest(r) && !localAddress(r.RemoteAddr) {
		writeErr(w, 403, "请使用 HTTPS 或本机 SSH 隧道读取连接令牌")
		return
	}
	s := a.tunnel.Load()
	if s == nil {
		writeErr(w, 409, "请先创建专用 Tunnel")
		return
	}
	if a.connector.Status(a.dbPath, s.Ref.ID).Installed {
		writeErr(w, 409, "连接器由主控托管，请通过向导修复，不要重复安装")
		return
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	if err := ensureTunnelConfig(ctx, token, s); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	secret, err := tunnelConnectorToken(ctx, token, s.Ref)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	writeJSON(w, map[string]any{"ok": true, "token": secret})
}
