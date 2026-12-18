package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/curve25519"

	"mmpanel/internal/sb"
	"mmpanel/internal/store"
	"mmpanel/internal/sub"
	"mmpanel/internal/xray"
)

type API struct {
	st     *store.Store
	hub    *Hub
	mux    *http.ServeMux
	up     websocket.Upgrader
	addr   string
	dbPath string
}

var errTimeout = errors.New("等待 Agent 响应超时")

func randID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func New(st *store.Store, dbPath string) *API {
	a := &API{st: st, hub: NewHub(), mux: http.NewServeMux(), dbPath: dbPath}
	a.up = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	a.routes()
	go a.trafficLoop()
	go a.certExpiryLoop()
	go a.acmeRenewLoop()
	return a
}

// applyTraffic 把一次拉取的流量累加到总计与日账
func (a *API) applyTraffic(serverID int64, tr map[string]map[string]int64) {
	date := time.Now().Format("2006-01-02")
	for name, v := range tr {
		if strings.HasPrefix(name, "user:") {
			u := strings.TrimPrefix(name, "user:")
			_ = a.st.AddUserTraffic(u, v["up"], v["down"])
			_ = a.st.AddDailyTraffic(date, serverID, "", u, v["up"], v["down"])
		} else {
			_ = a.st.AddInboundTraffic(serverID, name, v["up"], v["down"])
			_ = a.st.AddDailyTraffic(date, serverID, name, "", v["up"], v["down"])
		}
	}
}

// trafficLoop 每 60 秒向在线 Agent 拉一次流量（Agent 侧 -reset 清零）
func (a *API) trafficLoop() {
	t := time.NewTicker(60 * time.Second)
	for range t.C {
		for id, c := range a.hub.snapshot() {
			r, err := c.traffic()
			if err != nil {
				continue
			}
			a.applyTraffic(id, r.Traffic)
		}
		a.enforceUsers()
	}
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.mux.ServeHTTP(w, r) }

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	writeJSON(w, map[string]any{"ok": false, "error": msg})
}

func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if c, err := r.Cookie("mmp_s"); err == nil {
			tok = c.Value
		}
		if tok == "" {
			h := r.Header.Get("Authorization")
			if strings.HasPrefix(h, "Bearer ") {
				tok = strings.TrimPrefix(h, "Bearer ")
			}
		}
		if _, ok := a.st.CheckSession(tok); !ok {
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		next(w, r)
	}
}

func (a *API) routes() {
	m := a.mux
	m.HandleFunc("POST /api/login", a.hLogin)
	m.HandleFunc("POST /api/logout", a.hLogout)
	m.HandleFunc("GET /api/me", a.auth(a.hMe))
	m.HandleFunc("POST /api/password", a.hPassword)
	m.HandleFunc("GET /api/overview", a.auth(a.hOverview))

	m.HandleFunc("GET /api/servers", a.auth(a.hListServers))
	m.HandleFunc("POST /api/servers", a.auth(a.hCreateServer))
	m.HandleFunc("PUT /api/servers/{id}", a.auth(a.hUpdateServer))
	m.HandleFunc("DELETE /api/servers/{id}", a.auth(a.hDeleteServer))
	m.HandleFunc("POST /api/servers/{id}/token", a.auth(a.hRotateToken))
	m.HandleFunc("GET /api/servers/{id}/install", a.auth(a.hInstallCmd))
	m.HandleFunc("POST /api/servers/{id}/deploy", a.auth(a.hDeployServer))
	m.HandleFunc("GET /api/servers/{id}/config", a.auth(a.hServerConfig))
	m.HandleFunc("POST /api/servers/{id}/traffic", a.auth(a.hPollServerTraffic))

	m.HandleFunc("GET /api/inbounds", a.auth(a.hListInbounds))
	m.HandleFunc("POST /api/inbounds", a.auth(a.hCreateInbound))
	m.HandleFunc("PUT /api/inbounds/{id}", a.auth(a.hUpdateInbound))
	m.HandleFunc("DELETE /api/inbounds/{id}", a.auth(a.hDeleteInbound))
	m.HandleFunc("POST /api/inbounds/{id}/deploy", a.auth(a.hDeployInbound))

	m.HandleFunc("GET /api/users", a.auth(a.hListUsers))
	m.HandleFunc("POST /api/users", a.auth(a.hCreateUser))
	m.HandleFunc("PUT /api/users/{id}", a.auth(a.hUpdateUser))
	m.HandleFunc("DELETE /api/users/{id}", a.auth(a.hDeleteUser))
	m.HandleFunc("POST /api/users/{id}/deploy", a.auth(a.hDeployUser))

	m.HandleFunc("GET /api/traffic/daily", a.auth(a.hTrafficDaily))
	m.HandleFunc("GET /api/templates", a.auth(a.hListTemplates))
	m.HandleFunc("POST /api/templates", a.auth(a.hSaveTemplate))
	m.HandleFunc("DELETE /api/templates/{id}", a.auth(a.hDeleteTemplate))
	m.HandleFunc("GET /api/logs", a.auth(a.hLogs))
	m.HandleFunc("GET /api/backup/download", a.auth(a.hBackup))
	m.HandleFunc("POST /api/backup/restore", a.auth(a.hRestore))
	m.HandleFunc("GET /api/security/events", a.auth(a.hSecurityEvents))
	m.HandleFunc("GET /api/security/bans", a.auth(a.hSecurityBans))
	m.HandleFunc("DELETE /api/security/bans/{ip}", a.auth(a.hUnban))
	m.HandleFunc("POST /api/servers/{id}/ping", a.auth(a.hPingServer))
	m.HandleFunc("GET /api/2fa/status", a.auth(a.hTOTPStatus))
	m.HandleFunc("POST /api/2fa/setup", a.auth(a.hTOTPSetup))
	m.HandleFunc("POST /api/2fa/enable", a.auth(a.hTOTPEnable))
	m.HandleFunc("POST /api/2fa/disable", a.auth(a.hTOTPDisable))

	m.HandleFunc("GET /api/settings", a.auth(a.hGetSettings))
	m.HandleFunc("POST /api/settings", a.auth(a.hSetSettings))
	m.HandleFunc("POST /api/settings/test-notify", a.auth(a.hTestNotify))
	m.HandleFunc("POST /mcp", a.hMCP)

	m.HandleFunc("GET /api/certs", a.auth(a.hListCerts))
	m.HandleFunc("POST /api/certs", a.auth(a.hUploadCert))
	m.HandleFunc("POST /api/certs/acme", a.auth(a.hACMECert))
	m.HandleFunc("POST /api/certs/acme-http", a.auth(a.hACMEHTTP))
	m.HandleFunc("POST /api/cf/token", a.auth(a.hCFToken))
	m.HandleFunc("GET /api/cf/zones", a.auth(a.hCFZones))
	m.HandleFunc("POST /api/certs/cf", a.auth(a.hCFIssue))
	m.HandleFunc("DELETE /api/certs/{id}", a.auth(a.hDeleteCert))

	m.HandleFunc("GET /api/subscriptions", a.auth(a.hListSubs))
	m.HandleFunc("POST /api/subscriptions", a.auth(a.hCreateSub))
	m.HandleFunc("PUT /api/subscriptions/{id}", a.auth(a.hUpdateSub))
	m.HandleFunc("DELETE /api/subscriptions/{id}", a.auth(a.hDeleteSub))

	m.HandleFunc("GET /sub/u/{uuid}", a.hUserSub)
	m.HandleFunc("GET /sub/{token}", a.hSub)

	m.HandleFunc("GET /agent/ws", a.hAgentWS)
	m.HandleFunc("GET /agent.sh", a.hAgentSh)
	m.HandleFunc("GET /bin/mmpanel", a.hBin)

	m.HandleFunc("/", a.hStatic)
}

func idParam(r *http.Request) int64 {
	v, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return v
}

// ---------------- 认证 ----------------

func (a *API) hLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username, Password, Code string
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	ip := clientIP(r)
	if banned, exp := a.st.IPBanned(ip); banned {
		writeErr(w, 403, fmt.Sprintf("该 IP 已被封禁（到 %s）", time.Unix(exp, 0).Format("15:04:05")))
		return
	}
	id, ok := a.st.CheckLogin(req.Username, req.Password)
	if !ok {
		a.st.AddSecurityEvent(ip, "login_fail", req.Username, "")
		if a.st.CountRecentLoginFail(ip, time.Now().Unix()-600) >= 5 {
			a.st.BanIP(ip, "10 分钟内登录失败 5 次", 600)
			a.notify("🚫 MMPanel: IP " + ip + " 登录失败过多，已封禁 10 分钟")
		}
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	a.st.AddSecurityEvent(ip, "login_ok", req.Username, "")
	if a.totpEnabled() {
		if req.Code == "" {
			writeJSON(w, map[string]any{"ok": false, "need_2fa": true, "error": "需要两步验证码"})
			return
		}
		if !totpVerify(a.st.GetSetting("totp_secret"), req.Code) {
			writeErr(w, 401, "两步验证码不对")
			return
		}
	}
	tok, _ := a.st.CreateSession(id)
	http.SetCookie(w, &http.Cookie{Name: "mmp_s", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 7 * 86400})
	writeJSON(w, map[string]any{"ok": true, "username": req.Username})
}

func (a *API) hLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("mmp_s"); err == nil {
		a.st.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "mmp_s", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hMe(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]any{"ok": true}) }

func (a *API) hPassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Old, New string }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	c, err := r.Cookie("mmp_s")
	if err != nil {
		writeErr(w, 401, "未登录")
		return
	}
	id := a.st.AdminIDBySession(c.Value)
	if id == 0 {
		writeErr(w, 401, "未登录")
		return
	}
	if err := a.st.UpdatePassword(id, req.Old, req.New); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.st.DeleteSession(c.Value)
	http.SetCookie(w, &http.Cookie{Name: "mmp_s", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hOverview(w http.ResponseWriter, r *http.Request) {
	srv, inb, sb := a.st.CountAll()
	online := len(a.hub.OnlineIDs())
	writeJSON(w, map[string]any{"ok": true, "servers": srv, "inbounds": inb, "subscriptions": sb, "online": online})
}

// ---------------- Servers ----------------

func (a *API) hListServers(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListServers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	online := a.hub.OnlineIDs()
	for i := range list {
		if online[list[i].ID] {
			list[i].Status = "online"
		} else {
			list[i].Status = "offline"
		}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

func (a *API) hCreateServer(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Address string }
	_ = json.NewDecoder(r.Body).Decode(&req)
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "名称不能为空")
		return
	}
	s, err := a.st.CreateServer(strings.TrimSpace(req.Name), strings.TrimSpace(req.Address))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": s})
}

func (a *API) hUpdateServer(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Address string }
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := a.st.UpdateServer(idParam(r), req.Name, req.Address); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hDeleteServer(w http.ResponseWriter, r *http.Request) {
	_ = a.st.DeleteServer(idParam(r))
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hRotateToken(w http.ResponseWriter, r *http.Request) {
	t, err := a.st.RotateToken(idParam(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "token": t})
}

func (a *API) masterURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (a *API) hInstallCmd(w http.ResponseWriter, r *http.Request) {
	s, err := a.st.GetServer(idParam(r))
	if err != nil || s == nil {
		writeErr(w, 404, "服务器不存在")
		return
	}
	base := a.masterURL(r)
	cmd := fmt.Sprintf("curl -fsSL %s/agent.sh | sudo bash -s -- --master %s --token %s", base, base, s.Token)
	writeJSON(w, map[string]any{"ok": true, "command": cmd, "token": s.Token})
}

// buildSpec 把数据库中的入站转成 xray.InboundSpec
func buildSpec(in store.Inbound) xray.InboundSpec {
	s := xray.InboundSpec{
		Name: in.Name, Protocol: in.Protocol, Port: in.Port, Transport: in.Transport, Security: in.Security,
	}
	_ = json.Unmarshal([]byte(in.Params), &s)
	return s
}

// serverConfig 返回 (xray 配置, sing-box 配置)
func (a *API) serverConfig(serverID int64) (map[string]any, map[string]any, map[string]string, []extProc, error) {
	list, err := a.st.ListInbounds(serverID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	wg := map[string]string{}
	specMap := map[int64]xray.InboundSpec{}
	var xspecs, sspecs []xray.InboundSpec
	for _, in := range list {
		if !in.Enabled {
			continue
		}
		sp := buildSpec(in)
		if in.Protocol != "wireguard" {
			if users, err := a.st.InboundUsers(in.ID); err == nil {
				for _, u := range users {
					sp.Clients = append(sp.Clients, xray.Client{UUID: u.UUID, Password: u.Password, Email: "u-" + u.Name + "@mmpanel"})
				}
			}
		}
		if in.Core == "ext" {
			specMap[in.ID] = sp
		} else if in.Protocol == "wireguard" {
			wg["wg-"+in.Name] = sb.WireGuardConf(sp, in.Name)
		} else if in.Core == "sing-box" {
			sspecs = append(sspecs, sp)
		} else {
			xspecs = append(xspecs, sp)
		}
	}
	var sbc map[string]any
	if len(sspecs) > 0 {
		sbc = sb.BuildConfig(sspecs)
	}
	ext := buildExtProcs(list, specMap)
	return xray.BuildConfig(xspecs), sbc, wg, ext, nil
}

func (a *API) deployServer(serverID int64) (string, error) {
	cfg, sbc, wgc, extp, err := a.serverConfig(serverID)
	if err != nil {
		return "", err
	}
	c := a.hub.Get(serverID)
	if c == nil {
		return "", errors.New("该服务器不在线（Agent 未连接）")
	}
	files, _ := a.certFiles(serverID)
	r, err := c.apply(cfg, sbc, wgc, extp, files)
	if err != nil {
		return "", err
	}
	if !r.OK {
		return r.Msg, errors.New("Agent 执行失败: " + r.Msg)
	}
	return r.Msg, nil
}

func (a *API) hDeployServer(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	msg, err := a.deployServer(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "message": msg})
}

// hPollServerTraffic 立即向某服务器拉一次流量
func (a *API) hPollServerTraffic(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	c := a.hub.Get(id)
	if c == nil {
		writeErr(w, 500, "该服务器不在线（Agent 未连接）")
		return
	}
	r2, err := c.traffic()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	a.applyTraffic(id, r2.Traffic)
	a.enforceUsers()
	writeJSON(w, map[string]any{"ok": r2.OK, "traffic": r2.Traffic, "msg": r2.Msg})
}

func (a *API) hServerConfig(w http.ResponseWriter, r *http.Request) {
	cfg, sbc, wgc, extp, err := a.serverConfig(idParam(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "config": cfg, "singbox_config": sbc, "wireguard": wgc, "external": extp})
}

// ---------------- Inbounds ----------------

func (a *API) hListInbounds(w http.ResponseWriter, r *http.Request) {
	var sid int64
	if v := r.URL.Query().Get("server_id"); v != "" {
		sid, _ = strconv.ParseInt(v, 10, 64)
	}
	list, err := a.st.ListInbounds(sid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

type inboundReq struct {
	ServerID  int64          `json:"server_id"`
	Name      string         `json:"name"`
	Protocol  string         `json:"protocol"`
	Port      int            `json:"port"`
	Transport string         `json:"transport"`
	Security  string         `json:"security"`
	Params    map[string]any `json:"params"`
	Core      string         `json:"core"`
	Enabled   *bool          `json:"enabled"`
}

// fillDefaults 按协议/传输/安全层补全参数
func fillDefaults(req *inboundReq) map[string]any {
	p := req.Params
	if p == nil {
		p = map[string]any{}
	}
	str := func(k string) string {
		if v, ok := p[k].(string); ok {
			return v
		}
		return ""
	}
	set := func(k, v string) {
		if str(k) == "" {
			p[k] = v
		}
	}
	switch req.Protocol {
	case "snell", "snell5":
		set("password", xray.RandomPassword())
		if req.Security == "" {
			req.Security = "none"
		}
	case "shadowtls":
		set("password", xray.RandomPassword())
		set("uuid", xray.RandomPassword())
		set("sni", "www.microsoft.com")
		if req.Security == "" {
			req.Security = "tls"
		}
	case "socks":
		set("username", "mm"+randID()[:6])
		set("password", xray.RandomPassword())
		if req.Security == "" {
			req.Security = "none"
		}
	case "tuic":
		set("uuid", xray.NewUUID())
		set("password", xray.RandomPassword())
		set("sni", "www.example.com")
		if req.Security == "" {
			req.Security = "tls"
		}
	case "hysteria2", "anytls":
		set("password", xray.RandomPassword())
		set("sni", "www.example.com")
		if req.Security == "" || req.Security == "none" {
			req.Security = "tls"
		}
	case "wireguard":
		if str("private_key") == "" {
			priv, pub := realityKeys()
			cpriv, cpub := realityKeys()
			p["private_key"] = priv
			p["server_public_key"] = pub
			p["client_private_key"] = cpriv
			p["public_key"] = cpub
		}
		set("target", "172.19.0.2/32")
	case "vless":
		set("uuid", xray.NewUUID())
		if req.Transport == "" || req.Transport == "tcp" || req.Transport == "raw" {
			if req.Security == "reality" || req.Security == "tls" {
				set("flow", "xtls-rprx-vision")
			}
		}
		if req.Security == "reality" {
			set("server_name", "www.microsoft.com")
			set("sni", "www.microsoft.com")
			set("target", "www.microsoft.com:443")
			if str("private_key") == "" || str("public_key") == "" {
				priv, pub := realityKeys()
				p["private_key"] = priv
				p["public_key"] = pub
			}
			set("short_id", xray.RandomShortID())
		}
	case "vmess":
		set("uuid", xray.NewUUID())
	case "trojan":
		set("password", xray.RandomPassword())
		if req.Security == "" || req.Security == "none" {
			req.Security = "tls"
		}
	case "shadowsocks":
		if str("method") == "" {
			p["method"] = "2022-blake3-aes-128-gcm"
		}
		if str("password") == "" {
			p["password"] = xray.RandomPassword()
		}
	}
	return p
}

func realityKeys() (priv, pub string) {
	var key [32]byte
	_, _ = rand.Read(key[:])
	p, err := curve25519.X25519(key[:], curve25519.Basepoint)
	if err != nil {
		return "", ""
	}
	return b64(key[:]), b64(p)
}

func b64(b []byte) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	_ = chars
	return base64Raw(b)
}

func (a *API) hCreateInbound(w http.ResponseWriter, r *http.Request) {
	var req inboundReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.ServerID == 0 || req.Port == 0 || req.Protocol == "" {
		writeErr(w, 400, "缺少必填字段（server_id / protocol / port）")
		return
	}
	if req.Name == "" {
		req.Name = fmt.Sprintf("%s-%d", req.Protocol, req.Port)
	}
	if req.Transport == "" {
		req.Transport = "tcp"
	}
	if req.Security == "" {
		req.Security = "none"
	}
	p := fillDefaults(&req)
	if req.Transport == "xhttp" {
		if v, _ := p["path"].(string); v == "" {
			p["path"] = "/" + randID()
			if len(p["path"].(string)) < 4 {
				p["path"] = "/xhttp"
			}
		}
		if v, _ := p["host"].(string); v == "" {
			if sn, _ := p["sni"].(string); sn != "" {
				p["host"] = sn
			}
		}
	}
	if req.Core == "" {
		switch req.Protocol {
		case "snell", "snell5", "shadowtls":
			req.Core = "ext"
		case "hysteria2", "anytls", "tuic", "wireguard":
			req.Core = "sing-box"
		default:
			req.Core = "xray"
		}
	}
	pb, _ := json.Marshal(p)
	x := &store.Inbound{ServerID: req.ServerID, Name: req.Name, Protocol: req.Protocol, Port: req.Port,
		Transport: req.Transport, Security: req.Security, Params: string(pb), Core: req.Core, Enabled: true}
	if _, err := a.st.CreateInbound(x); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": x})
}

func (a *API) hUpdateInbound(w http.ResponseWriter, r *http.Request) {
	cur, err := a.st.GetInbound(idParam(r))
	if err != nil || cur == nil {
		writeErr(w, 404, "入站不存在")
		return
	}
	var req inboundReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Name != "" {
		cur.Name = req.Name
	}
	if req.Port != 0 {
		cur.Port = req.Port
	}
	if req.Transport != "" {
		cur.Transport = req.Transport
	}
	if req.Security != "" {
		cur.Security = req.Security
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.Params != nil {
		b, _ := json.Marshal(req.Params)
		cur.Params = string(b)
	}
	if err := a.st.UpdateInbound(cur); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": cur})
}

func (a *API) hDeleteInbound(w http.ResponseWriter, r *http.Request) {
	_ = a.st.DeleteInbound(idParam(r))
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hDeployInbound(w http.ResponseWriter, r *http.Request) {
	in, err := a.st.GetInbound(idParam(r))
	if err != nil || in == nil {
		writeErr(w, 404, "入站不存在")
		return
	}
	msg, err := a.deployServer(in.ServerID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "message": msg})
}

// ---------------- Subscriptions ----------------

func (a *API) hListSubs(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListSubs()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

func (a *API) hCreateSub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string  `json:"name"`
		InboundIDs   []int64 `json:"inbound_ids"`
		TrafficLimit int64   `json:"traffic_limit"`
		ExpireAt     int64   `json:"expire_at"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "名称不能为空")
		return
	}
	s, err := a.st.CreateSub(strings.TrimSpace(req.Name), req.InboundIDs)
	if err == nil && s != nil && (req.TrafficLimit != 0 || req.ExpireAt != 0) {
		s.TrafficLimit = req.TrafficLimit
		s.ExpireAt = req.ExpireAt
		_ = a.st.UpdateSub(s)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": s})
}

func (a *API) hUpdateSub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string  `json:"name"`
		InboundIDs   []int64 `json:"inbound_ids"`
		TrafficLimit int64   `json:"traffic_limit"`
		ExpireAt     int64   `json:"expire_at"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id := idParam(r)
	list, _ := a.st.ListSubs()
	var cur *store.Subscription
	for i := range list {
		if list[i].ID == id {
			cur = &list[i]
		}
	}
	if cur == nil {
		writeErr(w, 404, "订阅不存在")
		return
	}
	if req.Name != "" {
		cur.Name = req.Name
	}
	if req.InboundIDs != nil {
		b, _ := json.Marshal(req.InboundIDs)
		cur.InboundIDs = string(b)
	}
	cur.TrafficLimit = req.TrafficLimit
	cur.ExpireAt = req.ExpireAt
	if err := a.st.UpdateSub(cur); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": cur})
}

func (a *API) hDeleteSub(w http.ResponseWriter, r *http.Request) {
	_ = a.st.DeleteSub(idParam(r))
	writeJSON(w, map[string]any{"ok": true})
}

// subEntries 根据订阅构建节点列表
func (a *API) subEntries(sb *store.Subscription) ([]sub.Entry, int64, error) {
	var ids []int64
	_ = json.Unmarshal([]byte(sb.InboundIDs), &ids)
	all, err := a.st.ListInbounds(0)
	if err != nil {
		return nil, 0, err
	}
	var used int64
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []sub.Entry
	for _, in := range all {
		if !in.Enabled {
			continue
		}
		if len(ids) > 0 && !want[in.ID] {
			continue
		}
		srv, err := a.st.GetServer(in.ServerID)
		if err != nil || srv == nil {
			continue
		}
		addr := srv.Address
		if addr == "" {
			addr = "YOUR_SERVER_IP"
		}
		out = append(out, sub.Entry{Spec: buildSpec(in), Addr: addr, Label: in.Name})
		used += in.Up + in.Down
	}
	return out, used, nil
}

func (a *API) hSub(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	sb, err := a.st.SubByToken(tok)
	if err != nil || sb == nil {
		http.Error(w, "subscription not found", http.StatusNotFound)
		return
	}
	if sb.ExpireAt > 0 && time.Now().Unix() > sb.ExpireAt {
		http.Error(w, "subscription expired", 403)
		return
	}
	entries, used, err := a.subEntries(sb)
	if sb.TrafficLimit > 0 && used >= sb.TrafficLimit {
		http.Error(w, "quota exceeded", 403)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.writeSub(w, r, entries, sb.Name, used, sb.TrafficLimit, sb.ExpireAt)
}

func sniffFormat(r *http.Request) string {
	if f := strings.ToLower(r.URL.Query().Get("format")); f != "" {
		return f
	}
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	switch {
	case strings.Contains(ua, "sing-box"):
		return "singbox"
	case strings.Contains(ua, "clash"), strings.Contains(ua, "mihomo"), strings.Contains(ua, "stash"), strings.Contains(ua, "meta"):
		return "clash"
	case strings.Contains(ua, "surge"):
		return "surge"
	case strings.Contains(ua, "loon"):
		return "loon"
	case strings.Contains(ua, "quantumult"):
		return "quantumultx"
	default:
		return "v2ray"
	}
}

func (a *API) writeSub(w http.ResponseWriter, r *http.Request, entries []sub.Entry, name string, used, limit, expire int64) {
	upd := ""
	if expire > 0 {
		upd = fmt.Sprintf("; expire=%d", expire)
	}
	w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d%s", used, limit, upd))
	format := sniffFormat(r)
	body, ct := sub.Render(entries, name, format)
	if format == "clash" || format == "mihomo" || format == "clash-meta" || format == "stash" || format == "yaml" {
		if idStr := a.st.GetSetting("clash_template_id"); idStr != "" {
			var id int64
			_, _ = fmt.Sscanf(idStr, "%d", &id)
			if t, err := a.st.GetTemplate(id); err == nil && t != nil {
				body = sub.ClashTemplate(entries, name, t.Content)
			}
		}
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(body)
}

func (a *API) hTrafficDaily(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 365 {
			days = n
		}
	}
	totals, _ := a.st.DailyTotals(days)
	users, _ := a.st.TrafficByUser(days, 10)
	inbounds, _ := a.st.TrafficByInbound(days, 10)
	writeJSON(w, map[string]any{"ok": true, "days": days, "totals": totals, "users": users, "inbounds": inbounds})
}

// ---------------- Agent ----------------

func (a *API) hAgentWS(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	if tok == "" {
		tok = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	srv, err := a.st.ServerByToken(tok)
	if err != nil || srv == nil {
		writeErr(w, 401, "无效的服务器 token")
		return
	}
	conn, err := a.up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ac := &agentConn{srvID: srv.ID, conn: conn, pending: map[string]chan msgIn{}}
	first := a.hub.Get(srv.ID) == nil
	a.hub.Set(ac)
	a.st.MarkServer(srv.ID, true, "", false)
	if first {
		a.notify("🟢 MMPanel: 服务器「" + srv.Name + "」已上线")
	}
	defer func() {
		a.hub.Del(srv.ID, ac)
		a.st.MarkServer(srv.ID, false, "", false)
		_ = conn.Close()
		if a.hub.Get(srv.ID) == nil {
			a.notify("🔴 MMPanel: 服务器「" + srv.Name + "」已离线")
		}
	}()

	for {
		var m msgIn
		if err := conn.ReadJSON(&m); err != nil {
			return
		}
		switch m.Type {
		case "hello":
			a.st.MarkServer(srv.ID, true, m.Version, false)
		case "status":
			a.st.MarkServer(srv.ID, true, "", m.XrayRunning)
			ac.dispatch(m)
		case "result":
			a.st.MarkServer(srv.ID, true, "", m.OK)
			ac.dispatch(m)
		case "traffic":
			ac.dispatch(m)
		}
	}
}

func (a *API) hAgentSh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = w.Write([]byte(agentSh))
}

func (a *API) hBin(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, "no binary", 500)
		return
	}
	http.ServeFile(w, r, exe)
}

func (a *API) hStatic(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/agent") || strings.HasPrefix(r.URL.Path, "/sub/") {
		http.NotFound(w, r)
		return
	}
	serveWeb(w, r)
}

var _ = time.Now
