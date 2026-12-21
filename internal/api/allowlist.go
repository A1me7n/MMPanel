package api

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"

	"mmpanel/internal/store"
)

// Only a CF origin or a Tunnel route authenticated by the existing listener
// can override the TCP peer. An unknown proxy's shared IP cannot identify an
// individual administrator. In particular there is no loopback exemption.
func allowlistSource(r *http.Request) (netip.Addr, string) {
	ip, err := netip.ParseAddr(clientIP(r))
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, "无法确认访问地址"
	}
	ip = ip.Unmap()
	if _, ok := r.Context().Value(verifiedCFClient{}).(netip.Addr); ok {
		if ip.IsLoopback() {
			return netip.Addr{}, "无法确认访客地址"
		}
		return ip, "Cloudflare 已验证访客地址"
	}
	for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "X-Forwarded-Host", "X-Forwarded-Proto", "True-Client-IP"} {
		if len(r.Header.Values(key)) > 0 {
			return netip.Addr{}, "无法核实反向代理的访客地址"
		}
	}
	if cloudflareContains(ip) {
		return netip.Addr{}, "请使用已验证的 Cloudflare 回源或 Tunnel"
	}
	if ip.IsLoopback() {
		host := requestHostname(r)
		hostIP, _ := netip.ParseAddr(host)
		if host != "localhost" && !hostIP.Unmap().IsLoopback() {
			return netip.Addr{}, "无法核实本机代理的访客地址"
		}
		return ip, "本机回环地址"
	}
	return ip, "直连地址"
}

// Use the final ServeMux route instead of a URL prefix, keeping new routes
// restricted by default even under /api/public/. Dedicated hosts have already
// been checked by ServeHTTP. Agent installation and checks remain available.
func (a *API) enforceAllowlist(w http.ResponseWriter, r *http.Request) bool {
	_, pattern := a.mux.Handler(r)
	switch pattern {
	case "GET /agent/ws", "GET /agent.sh", "GET /monitor.sh", "GET /bin/mmpanel",
		"GET /status", "GET /api/public/status", "GET /api/health",
		"GET /sub/health", "GET /sub/{token}", "GET /sub/u/{uuid}":
		return true
	}
	if a.allowlistRequestAllowed(r) {
		return true
	}
	w.Header().Set("Cache-Control", "private, no-store")
	const msg = "当前网络无法访问管理面板，请切换到白名单内的网络或联系主控管理员"
	if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
		writeErr(w, http.StatusForbidden, msg)
	} else {
		http.Error(w, msg, http.StatusForbidden)
	}
	return false
}

func (a *API) allowlistRequestAllowed(r *http.Request) bool {
	list, err := a.st.ReadAllowlist()
	if err != nil {
		return false
	}
	if !list.Enabled {
		return true
	}
	ip, _ := allowlistSource(r)
	return ip.IsValid() && list.Allows(ip)
}

func (a *API) registerAllowlist(m *http.ServeMux) {
	m.HandleFunc("GET /api/security/allowlist", a.auth(a.hAllowlist))
	m.Handle("PUT /api/security/allowlist", a.auth(http.NewCrossOriginProtection().Handler(http.HandlerFunc(a.hSaveAllowlist)).ServeHTTP))
}

func (a *API) hAllowlist(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ReadAllowlist()
	if err != nil {
		writeErr(w, 500, "无法读取管理 IP 白名单")
		return
	}
	ip, source := allowlistSource(r)
	current := ""
	if ip.IsValid() {
		current = ip.String()
	}
	writeJSON(w, map[string]any{
		"ok": true, "enabled": list.Enabled, "entries": list.Entries, "revision": list.Revision,
		"current_ip": current, "source": source, "secure": vpsScheme(r) != "", "totp": a.totpEnabled(),
	})
}

func (a *API) hSaveAllowlist(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址登录面板后设置白名单")
		return
	}
	ip, _ := allowlistSource(r)
	if !ip.IsValid() {
		writeErr(w, 403, "无法确认当前访问 IP，请检查反向代理或 Cloudflare 回源设置")
		return
	}
	var req struct {
		Enabled  *bool    `json:"enabled"`
		Entries  []string `json:"entries"`
		Revision string   `json:"revision"`
		Password string   `json:"password"`
		Code     string   `json:"code"`
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if err != nil || media != "application/json" || d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || req.Enabled == nil || req.Entries == nil || req.Revision == "" {
		writeErr(w, 400, "请检查白名单设置后重试")
		return
	}
	user, ok := a.confirmAdmin(w, r, req.Password, req.Code, "allowlist")
	if !ok {
		return
	}
	cookie, _ := r.Cookie("mmp_s") // required by terminalOrigin above
	err = a.st.SaveAllowlist(*req.Enabled, req.Entries, req.Revision, user, cookie.Value, ip)
	switch {
	case errors.Is(err, store.ErrAllowlistInvalid):
		writeErr(w, 400, err.Error())
	case errors.Is(err, store.ErrAllowlistChanged):
		writeErr(w, 409, err.Error())
	case err != nil:
		writeErr(w, 500, "保存白名单失败，请刷新并核对配置")
	default:
		a.hAllowlist(w, r)
	}
}
