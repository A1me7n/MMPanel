package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/curve25519"

	"mmpanel/internal/sb"
	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

type API struct {
	st               *store.Store
	hub              *Hub
	mux              *http.ServeMux
	up               websocket.Upgrader
	addr             string
	dbPath           string
	totpMu           sync.Mutex // 串行处理密钥的生成、启用与停用
	deployments      sync.Map   // serverID => *sync.Mutex
	renewals         sync.Map   // certID => struct{} during a certificate change
	writes           sync.RWMutex
	bindingsMu       sync.Mutex
	backupMu         sync.Mutex
	scheduled        scheduledBackupRuntime
	OnReady          func() error // set before ServePanel for a trial boot
	updating         atomic.Bool
	checking         atomic.Bool
	sources          sourceRuntime
	diagnostics      diagnosticGate
	line             lineRuntime
	tasks            taskRuntime
	terminals        diagnosticGate
	watch            watchRuntime
	subscriptionHost atomic.Pointer[subscriptionHost]
	tunnel           atomic.Pointer[tunnelSettings]
	connector        managedConnector
	subAccess        subFailureLimiter
	listener         atomic.Pointer[listenerInfo]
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
	go a.sourceLoop()
	go a.trafficLoop()
	go a.alertRetryLoop()
	go a.resourceAlertLoop()
	go a.certExpiryLoop()
	go a.acmeRenewLoop()
	go a.watchLoop()
	go a.agentQualityLoop()
	go a.loginAlertLoop()
	go a.scheduledBackupLoop()
	go a.lineLoop()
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
		a.taskBegin("traffic", time.Now().Add(time.Minute))
		success, failures := 0, 0
		for id, c := range a.hub.snapshot() {
			if c.readOnly() {
				continue
			}
			r, err := c.traffic()
			if err != nil {
				failures++
				continue
			}
			success++
			a.applyTraffic(id, r.Traffic)
		}
		a.enforceUsers()
		a.taskDone("traffic", fmt.Sprintf("本轮成功 %d 台，失败 %d 台", success, failures), failures > 0)
	}
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(requestHostname(r), tunnelSuffix) {
		r = a.tunnelRequest(w, r)
		if r == nil {
			return
		}
	}
	if b := a.tunnel.Load().binding("status"); b != nil && (&subscriptionHost{name: b.Host}).matches(r) {
		a.serveStatusHost(w, r)
		return
	}
	if b := a.tunnel.Load().binding("sub"); b != nil && (&subscriptionHost{name: b.Host}).matches(r) && !validTunnelSubPath(r) {
		http.NotFound(w, r)
		return
	}
	if h := a.subscriptionHost.Load(); h != nil && h.matches(r) && !strings.HasPrefix(r.URL.Path, "/sub/") {
		http.NotFound(w, r)
		return
	}
	if !a.enforceAllowlist(w, r) {
		return
	}
	// Let in-flight administrative writes finish before scheduling a restart.
	if r.Method != "GET" && r.Method != "HEAD" && r.URL.Path != "/api/update/apply" && (strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp") {
		if !a.writes.TryRLock() {
			writeErr(w, 503, "主控正在更新，请稍后重试")
			return
		}
		defer a.writes.RUnlock()
		if a.updating.Load() {
			writeErr(w, 503, "主控正在更新，请稍后重试")
			return
		}
	}
	a.mux.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	writeJSON(w, map[string]any{"ok": false, "error": msg})
}

func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		name, ok := a.st.ActiveAdmin(sessionToken(r))
		if !ok {
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, name)))
	}
}

func (a *API) routes() {
	a.loadSubscriptionHost()
	m := a.mux
	m.HandleFunc("GET /api/update", a.auth(a.hUpdateStatus))
	m.HandleFunc("POST /api/update/check", a.auth(a.hCheckUpdate))
	m.HandleFunc("POST /api/update/apply", a.auth(a.hApplyUpdate))
	m.HandleFunc("GET /api/panel/restart", a.auth(a.hPanelRestart))
	m.Handle("POST /api/panel/restart", a.auth(http.NewCrossOriginProtection().Handler(http.HandlerFunc(a.hPanelRestart)).ServeHTTP))
	a.registerTunnelRoutes(m)
	a.registerImportRoutes(m)
	a.registerSourceRoutes(m)
	a.registerVPSRoutes(m)
	a.registerWatchRoutes(m)
	a.registerAgentOps(m)
	a.registerAllowlist(m)
	a.registerSecurityCenter(m)
	a.registerScheduledBackups(m)
	a.registerDelivery(m)
	a.registerLines(m)
	a.registerTasks(m)
	a.registerCostRoutes(m)
	a.registerComponents(m)
	m.HandleFunc("GET /api/servers/{id}/files", a.auth(a.hAgentFiles))
	m.HandleFunc("POST /api/servers/{id}/files", a.auth(a.hAgentFiles))
	m.HandleFunc("POST /api/servers/{id}/deployment-task", a.auth(a.hDeploymentTask))
	m.HandleFunc("POST /api/servers/{id}/deployment-restore", a.auth(a.hDeploymentRestore))
	m.HandleFunc("POST /api/servers/{id}/deployment-check", a.auth(a.hDeploymentPreflight))
	m.Handle("POST /api/monitor/locate", a.auth(http.NewCrossOriginProtection().Handler(http.HandlerFunc(a.hLocateFleet)).ServeHTTP))
	m.HandleFunc("POST /api/login", a.hLogin)
	m.HandleFunc("POST /api/logout", a.hLogout)
	m.HandleFunc("GET /api/me", a.auth(a.hMe))
	m.HandleFunc("POST /api/password", a.hPassword)
	m.HandleFunc("GET /api/overview", a.auth(a.hOverview))
	m.HandleFunc("GET /api/monitor", a.auth(a.hMonitor))
	m.HandleFunc("GET /api/servers/{id}/metrics", a.auth(a.hMetrics))
	m.HandleFunc("PUT /api/servers/{id}/meta", a.auth(a.hServerMeta))

	m.HandleFunc("GET /api/servers", a.auth(a.hListServers))
	m.HandleFunc("POST /api/servers", a.auth(a.hCreateServer))
	m.HandleFunc("PUT /api/servers/{id}", a.auth(a.hUpdateServer))
	m.HandleFunc("DELETE /api/servers/{id}", a.auth(a.hDeleteServer))
	m.HandleFunc("POST /api/servers/{id}/token", a.auth(a.hRotateToken))
	m.HandleFunc("GET /api/servers/{id}/install", a.auth(a.hInstallCmd))
	m.HandleFunc("POST /api/servers/{id}/deploy", a.auth(a.hDeployServer))
	m.HandleFunc("POST /api/servers/{id}/diagnose", a.auth(a.hDiagnose))
	m.HandleFunc("POST /api/servers/{id}/batch-inbounds", a.auth(a.hBatchInbounds))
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
	m.HandleFunc("DELETE /api/templates/default", a.auth(a.hClearDefaultTemplate))
	m.HandleFunc("DELETE /api/templates/{id}", a.auth(a.hDeleteTemplate))
	m.HandleFunc("GET /api/logs", a.auth(a.hLogs))
	m.HandleFunc("GET /api/backup/download", a.auth(a.hBackup))
	m.HandleFunc("POST /api/backup/restore", a.auth(a.hRestore))
	m.HandleFunc("GET /api/backup/restore", a.auth(a.hRestoreStatus))
	m.HandleFunc("POST /api/backup/restore/confirm", a.auth(a.hRestoreConfirm))
	m.HandleFunc("DELETE /api/backup/restore", a.auth(a.hRestoreCancel))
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
	m.HandleFunc("PUT /api/certs/{id}/renewal", a.auth(a.hRenewalPolicy))
	m.HandleFunc("POST /api/certs/{id}/renew", a.auth(a.hRenewNow))
	m.HandleFunc("POST /api/cf/token", a.auth(a.hCFToken))
	m.HandleFunc("GET /api/domains", a.auth(a.hDomainSettings))
	m.HandleFunc("PUT /api/domains/panel", a.auth(a.hPanelDomain))
	m.HandleFunc("PUT /api/servers/{id}/domain", a.auth(a.hNodeDomain))
	m.HandleFunc("DELETE /api/cf/token", a.auth(a.hCFDisconnect))
	m.HandleFunc("POST /api/cf/dns/preview", a.auth(a.hCFPreview))
	m.HandleFunc("POST /api/cf/dns/apply", a.auth(a.hCFApply))
	m.HandleFunc("GET /api/cf/zones", a.auth(a.hCFZones))
	m.HandleFunc("POST /api/certs/cf", a.auth(a.hCFIssue))
	m.HandleFunc("DELETE /api/certs/{id}", a.auth(a.hDeleteCert))

	m.HandleFunc("GET /api/deployments", a.auth(a.hDeployments))
	m.HandleFunc("GET /api/subscriptions", a.auth(a.hListSubs))
	m.HandleFunc("PUT /api/subscriptions/base-url", a.auth(a.hSubBaseURL))
	m.HandleFunc("GET /api/subscriptions/base-url", a.auth(a.hGetSubBaseURL))
	m.HandleFunc("POST /api/subscriptions/{id}/rotate", a.auth(a.hRotateSub))
	m.HandleFunc("POST /api/subscriptions/{id}/link", a.auth(a.hSubShare))
	m.HandleFunc("GET /api/subscriptions/{id}/preview", a.auth(a.hPreviewSub))
	m.HandleFunc("GET /api/subscriptions/{id}/qr", a.auth(a.hSubShare))
	m.HandleFunc("POST /api/subscriptions", a.auth(a.hCreateSub))
	m.HandleFunc("PUT /api/subscriptions/{id}", a.auth(a.hUpdateSub))
	m.HandleFunc("DELETE /api/subscriptions/{id}", a.auth(a.hDeleteSub))

	m.HandleFunc("GET /sub/u/{uuid}", a.hUserSub)
	m.HandleFunc("GET /sub/{token}", a.hSub)

	m.HandleFunc("GET /agent/ws", a.hAgentWS)
	m.HandleFunc("GET /agent.sh", a.hAgentSh)
	m.HandleFunc("GET /monitor.sh", a.hMonitorSh)
	m.HandleFunc("GET /bin/mmpanel", a.hBin)

	m.HandleFunc("/", a.hStatic)
}

func idParam(r *http.Request) int64 {
	v, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return v
}

// ---------------- 认证 ----------------

func (a *API) recordLoginFailure(ip, username, detail string) {
	_ = a.st.RecordLoginFailure(ip, username, detail)
}

func (a *API) hLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username, Password, Code string
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	ip := clientIP(r)
	if banned, exp := a.st.IPBanned(ip); banned {
		writeErr(w, 403, fmt.Sprintf("该 IP 已被封禁（到 %s）", time.Unix(exp, 0).Format("15:04:05")))
		return
	}
	login, ok := a.st.VerifyLogin(req.Username, req.Password)
	if !ok {
		a.recordLoginFailure(ip, req.Username, "password")
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	secret, err := a.st.ReadSetting("totp_secret")
	if err != nil {
		writeErr(w, 500, "无法读取两步验证设置")
		return
	}
	if secret != "" {
		if req.Code == "" {
			writeJSON(w, map[string]any{"ok": false, "need_2fa": true, "error": "需要两步验证码"})
			return
		}
		if !totpVerify(secret, req.Code) {
			a.recordLoginFailure(ip, req.Username, "totp")
			writeErr(w, 401, "两步验证码不对")
			return
		}
	}
	tok, err := a.st.CreateBrowserSession(login, ip, sessionDevice(r.UserAgent()))
	if errors.Is(err, store.ErrLoginChanged) {
		writeErr(w, 401, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, "创建会话失败")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "mmp_s", Value: tok, Path: "/", HttpOnly: true, Secure: r.TLS != nil || isTunnelRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: 7 * 86400})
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
	if err := a.st.UpdatePasswordFrom(id, req.Old, req.New, clientIP(r)); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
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
	disabled, policyErr := a.st.DisabledAgentUpgrades()
	for i := range list {
		list[i].UpgradeDisabled = policyErr != nil || disabled[list[i].ID]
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
	if err := a.st.DeleteServer(idParam(r)); err != nil {
		writeErr(w, 500, "删除服务器失败")
		return
	}
	a.disconnect(idParam(r))
	a.audit(r, "server_deleted", fmt.Sprintf("VPS %d", idParam(r)))
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hRotateToken(w http.ResponseWriter, r *http.Request) {
	event := requestEvent(r, "agent_token_rotated", fmt.Sprintf("VPS %d", idParam(r)))
	t, err := a.st.RotateTokenWithAudit(idParam(r), event)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	a.disconnect(idParam(r))
	writeJSON(w, map[string]any{"ok": true, "token": t})
}

func (a *API) masterURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

var installHost = regexp.MustCompile(`^([a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(:[0-9]{1,5})?$`)

func (a *API) hInstallCmd(w http.ResponseWriter, r *http.Request) {
	s, err := a.st.GetServer(idParam(r))
	if err != nil || s == nil {
		writeErr(w, 404, "服务器不存在")
		return
	}
	if !installHost.MatchString(r.Host) {
		writeErr(w, 400, "主控地址无效")
		return
	}
	base := a.masterURL(r)
	if panel := a.publishedURL("panel"); panel != "" {
		base, err = panelOrigin(panel)
		if err != nil {
			writeErr(w, 400, "请检查已保存的面板域名")
			return
		}
	}
	token := strings.ReplaceAll(s.Token, "'", "'\\''")
	cmd := fmt.Sprintf("curl -gfsSL '%s/agent.sh' | sudo bash -s -- --master '%s' --token '%s'", base, base, token)
	watch := fmt.Sprintf("curl -gfsSL '%s/monitor.sh' | sudo bash -s -- '%s' '%s'", base, base, token)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "command": cmd, "monitor_command": watch, "token": s.Token})
}

// buildSpec 把数据库中的入站转成 xray.InboundSpec
func buildSpec(in store.Inbound) xray.InboundSpec {
	var s xray.InboundSpec
	_ = json.Unmarshal([]byte(in.Params), &s)
	// Parameters from older clients can repeat stale values. Deploy only the
	// listener and protocol the administrator actually reviewed.
	s.Name, s.Protocol, s.Port, s.Transport, s.Security = in.Name, in.Protocol, in.Port, in.Transport, in.Security
	// Early drafts used unpadded URL-safe base64 for all protocols. Keep
	// the original key bytes while supplying the encoding each core expects.
	if s.Protocol == "wireguard" {
		s.PrivateKey = standardKey(s.PrivateKey, 32)
		s.PublicKey = standardKey(s.PublicKey, 32)
		s.ClientPrivateKey = standardKey(s.ClientPrivateKey, 32)
		s.ServerPublicKey = standardKey(s.ServerPublicKey, 32)
	} else if s.Protocol == "shadowsocks" && (s.Method == "" || s.Method == "2022-blake3-aes-128-gcm") {
		s.Password = standardKey(s.Password, 16)
	}
	return s
}

func standardKey(key string, size int) string {
	raw, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil || len(raw) != size {
		return key
	}
	return base64.StdEncoding.EncodeToString(raw)
}

var wgName = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,12}$`)

// serverConfig captures the draft once, including the exact users and
// certificate files used to generate the agent payload.
func (a *API) serverConfig(serverID int64) (*deploymentPlan, error) {
	inputs, err := a.st.DeploymentInputs(serverID)
	if err != nil {
		return nil, err
	}
	plan := newDeploymentPlan(serverID, inputs)
	plan.blocked = portConflict(inputs.Inbounds)
	specMap := map[int64]xray.InboundSpec{}
	var xspecs, sspecs []xray.InboundSpec
	for _, in := range inputs.Inbounds {
		sp := nodeSpec(in, inputs.Address)
		for _, device := range inputs.Devices[in.ID] {
			if plan.snapshot.DeviceIDs == nil {
				plan.snapshot.DeviceIDs = map[int64][]int64{}
			}
			plan.snapshot.DeviceIDs[in.ID] = append(plan.snapshot.DeviceIDs[in.ID], device.ID)
			sp.Clients = append(sp.Clients, xray.Client{UUID: device.UUID, Password: device.Password, Email: fmt.Sprintf("device-%d@mmpanel", device.ID)})
		}
		if in.Protocol != "wireguard" {
			for _, u := range inputs.Users[in.ID] {
				sp.Clients = append(sp.Clients, xray.Client{UUID: u.UUID, Password: u.Password, Email: "u-" + u.Name + "@mmpanel"})
			}
		}
		plan.addInbound(in, sp, inputs.Certs)
		if in.Core == "ext" {
			specMap[in.ID] = sp
		} else if in.Protocol == "wireguard" {
			iface := "wg-" + in.Name
			if !wgName.MatchString(in.Name) {
				iface = fmt.Sprintf("wg-%x", in.ID)
			}
			if _, exists := plan.wireguard[iface]; exists {
				plan.blocked = "WireGuard 接口名称重复，请给节点使用不同名称"
			}
			plan.wireguard[iface] = sb.WireGuardConf(sp, in.Name)
		} else if in.Core == "sing-box" {
			sspecs = append(sspecs, sp)
		} else {
			xspecs = append(xspecs, sp)
		}
	}
	// Clearing the last managed sing-box inbound needs an explicit empty
	// config. Sending nil makes legacy agents keep their old listeners.
	if len(sspecs) > 0 || (inputs.Applied != nil && inputs.Applied.SingBox) {
		plan.singbox = sb.BuildConfig(sspecs)
		plan.snapshot.SingBox = true
	}
	plan.external = buildExtProcs(inputs.Inbounds, specMap)
	plan.config = xray.BuildConfig(xspecs)
	// A renewal must not grant a newly added device access before review.
	if len(plan.snapshot.DeviceIDs) > 0 {
		plan.snapshot.SourceHash = revision(plan.snapshot.SourceHash, plan.snapshot.DeviceIDs)
	}
	plan.finalize()
	return plan, nil
}

func (a *API) deployServer(r *http.Request, serverID int64) (string, error) {
	msg, _, err := a.deployVersion(r, serverID, "", false)
	return msg, err
}

func (a *API) hDeployServer(w http.ResponseWriter, r *http.Request) {
	a.respondDeploy(w, r, idParam(r))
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
	plan, err := a.serverConfig(idParam(r))
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	writeJSON(w, map[string]any{
		"ok": true, "config": plan.config, "singbox_config": plan.singbox,
		"wireguard": plan.wireguard, "external": plan.external, "deployment": a.deploymentState(plan),
	})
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
	if r.URL.Query().Get("summary") == "1" {
		for i := range list {
			list[i].Params = ""
		}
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
		if req.Security == "" {
			req.Security = "tls"
		}
	case "hysteria2", "anytls":
		set("password", xray.RandomPassword())
		if req.Security == "" || req.Security == "none" {
			req.Security = "tls"
		}
	case "wireguard":
		if str("private_key") == "" {
			priv, pub := realityKeys()
			cpriv, cpub := realityKeys()
			p["private_key"] = standardKey(priv, 32)
			p["server_public_key"] = standardKey(pub, 32)
			p["client_private_key"] = standardKey(cpriv, 32)
			p["public_key"] = standardKey(cpub, 32)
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
			p["password"] = xray.ShadowsocksPassword(str("method"))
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
	if req.ServerID <= 0 || req.Port < 1 || req.Port > 65535 || req.Protocol == "" {
		writeErr(w, 400, "请选择服务器和协议，端口范围为 1–65535")
		return
	}
	if srv, err := a.st.GetServer(req.ServerID); err != nil || srv == nil {
		writeErr(w, 404, "服务器不存在")
		return
	}
	x := newInbound(req)
	if _, err := a.st.CreateInbound(x); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": x})
}

func newInbound(req inboundReq) *store.Inbound {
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
	return &store.Inbound{ServerID: req.ServerID, Name: req.Name, Protocol: req.Protocol, Port: req.Port,
		Transport: req.Transport, Security: req.Security, Params: string(pb), Core: req.Core, Enabled: true}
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
		if req.Port < 1 || req.Port > 65535 {
			writeErr(w, 400, "端口范围为 1–65535")
			return
		}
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
	a.respondDeploy(w, r, in.ServerID)
}

// ---------------- Traffic ----------------

func (a *API) hTrafficDaily(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 365 {
			days = n
		}
	}
	var id int64
	if raw := r.URL.Query().Get("server_id"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			writeErr(w, 400, "服务器编号无效")
			return
		}
		id = n
	}
	report, err := a.st.TrafficReport(days, id)
	if err != nil {
		writeErr(w, 500, "读取业务流量失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "days": days, "server_id": id, "totals": report.Totals, "users": report.Users, "inbounds": report.Inbounds, "servers": report.Servers})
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
	// Both legacy and current agents send hello first. Check the capability
	// before publishing a connection that can receive deployment requests.
	conn.SetReadLimit(4 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hello msgIn
	if conn.ReadJSON(&hello) != nil || hello.Type != "hello" || len(hello.Version) > 64 {
		_ = conn.Close()
		return
	}
	// A token may have been rotated while waiting for the first frame.
	if current, err := a.st.GetServer(srv.ID); err != nil || current == nil || current.Token != tok {
		_ = conn.Close()
		return
	}
	ac := &agentConn{srvID: srv.ID, conn: conn, monitorOnly: hello.MonitorOnly, canDiagnose: hello.Diagnostics && !hello.MonitorOnly, pending: map[string]chan msgIn{}}
	ac.canManageVPS = hello.VPSManagement && !hello.MonitorOnly
	ac.files = hello.CanFiles && !hello.MonitorOnly && vpsScheme(r) != ""
	ac.closed = make(chan struct{})
	defer close(ac.closed)
	ac.canPreflight = hello.CanPreflight && !hello.MonitorOnly
	ac.canComponents = hello.Components && !hello.MonitorOnly
	ac.canChangeComponents = ac.canComponents && hello.ComponentWrite && vpsScheme(r) != ""
	if !ac.acceptAgentOps(hello) {
		_ = conn.Close()
		return
	}
	ac.initTerminal(vpsScheme(r) == "https")
	defer ac.terminal.Stop()
	conn.SetPongHandler(ac.receivePong)
	first := a.hub.Get(srv.ID) == nil
	a.hub.Set(ac)
	if ac.canPreflight && hello.LastTask != nil {
		a.reconcileDeployment(ac, *hello.LastTask)
	}
	_ = a.st.RecordAgentMode(srv.ID, hello.MonitorOnly)
	a.st.MarkServer(srv.ID, true, hello.Version, false)
	if first {
		a.serverIncident(srv.ID, srv.Name, true)
		go a.notify("🟢 MMPanel: 服务器「" + srv.Name + "」已上线")
	}
	defer func() {
		_ = conn.Close()
		if a.hub.Del(srv.ID, ac) {
			a.st.MarkServer(srv.ID, false, "", false)
			a.serverIncident(srv.ID, srv.Name, false)
			a.notify("🔴 MMPanel: 服务器「" + srv.Name + "」已离线")
		}
	}()

	timeout := 240 * time.Second
	for {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		var m msgIn
		if err := conn.ReadJSON(&m); err != nil {
			return
		}
		if a.hub.Get(srv.ID) != ac {
			return
		}
		switch m.Type {
		case "terminal":
			ac.terminal.Deliver(m.Terminal)
		case "metrics":
			timeout = 45 * time.Second
			if m.Sample != nil {
				a.acceptSample(ac, *m.Sample)
				if err := ac.ping(); err != nil {
					return
				}
			}
		case "status":
			a.st.MarkServer(srv.ID, true, "", m.XrayRunning)
			ac.dispatch(m)
		case "result":
			a.st.TouchServer(srv.ID)
			if !ac.dispatch(m) && strings.HasPrefix(m.ID, deploymentPrefix) {
				a.reconcileDeployment(ac, AgentDeploymentResult{ID: m.ID, Version: m.Version, OK: m.OK, Msg: m.Msg})
			}
		case "traffic", "diagnostics", "vps":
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
