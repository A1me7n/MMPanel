package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"mmpanel/internal/store"
)

type actorKey struct{}

func sessionToken(r *http.Request) string {
	if c, err := r.Cookie("mmp_s"); err == nil && c.Value != "" {
		return c.Value
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return token
}

// Only pass fixed descriptions and internal IDs. Never log request bodies,
// command output, user agents, key material or provider error responses.
func requestEvent(r *http.Request, kind, detail string) store.SecurityEvent {
	actor, _ := r.Context().Value(actorKey{}).(string)
	return store.SecurityEvent{IP: clientIP(r), Kind: kind, Username: actor, Detail: detail}
}

func (a *API) audit(r *http.Request, kind, detail string) {
	e := requestEvent(r, kind, detail)
	a.st.AddSecurityEvent(e.IP, e.Kind, e.Username, e.Detail)
}

func sessionDevice(ua string) string {
	platform := "未知平台"
	switch {
	case strings.Contains(ua, "iPhone"):
		platform = "iPhone"
	case strings.Contains(ua, "iPad"):
		platform = "iPad"
	case strings.Contains(ua, "Android"):
		platform = "Android"
	case strings.Contains(ua, "Windows"):
		platform = "Windows"
	case strings.Contains(ua, "Macintosh"):
		platform = "macOS"
	case strings.Contains(ua, "Linux"):
		platform = "Linux"
	}
	browser := "其他客户端"
	switch {
	case strings.Contains(ua, "Edg/") || strings.Contains(ua, "EdgiOS/") || strings.Contains(ua, "EdgA/"):
		browser = "Edge"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	return browser + " · " + platform
}

func (a *API) registerSecurityCenter(m *http.ServeMux) {
	m.HandleFunc("GET /api/security/center", a.auth(a.hSecurityCenter))
	m.HandleFunc("GET /api/security/sessions", a.auth(a.hSessions))
	protect := http.NewCrossOriginProtection()
	m.HandleFunc("POST /api/security/sessions/revoke", a.auth(protect.Handler(http.HandlerFunc(a.hRevokeSessions)).ServeHTTP))
	m.HandleFunc("PUT /api/security/alerts", a.auth(protect.Handler(http.HandlerFunc(a.hLoginAlerts)).ServeHTTP))
}

func (a *API) hSessions(w http.ResponseWriter, r *http.Request) {
	rows, err := a.st.LoginSessions(sessionToken(r))
	if err != nil {
		writeErr(w, 500, "读取会话失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": rows, "secure": vpsScheme(r) != ""})
}

var sessionRef = regexp.MustCompile("^[a-f0-9]{32}$")

func (a *API) hRevokeSessions(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请在 HTTPS 面板或本机回环地址操作")
		return
	}
	var req struct {
		ID      string
		Confirm bool
	}
	if !decodeVPS(w, r, &req) {
		return
	}
	if !req.Confirm || req.ID != "others" && !sessionRef.MatchString(req.ID) {
		writeErr(w, 400, "请确认要注销的会话")
		return
	}
	n, err := a.st.RevokeSessions(sessionToken(r), req.ID, clientIP(r))
	if errors.Is(err, store.ErrSessionMissing) {
		writeErr(w, 409, "会话已失效或不能注销当前设备，请刷新")
		return
	}
	if err != nil {
		writeErr(w, 500, "注销未完成，请刷新后重试")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "count": n})
}

const loginAlertsKey = "_security_alerts_v1"

type loginAlerts struct {
	NewIP    bool `json:"new_ip"`
	Failures bool `json:"failures"`
	Password bool `json:"password"`
}

func (a *API) loginAlerts() loginAlerts {
	var v loginAlerts
	if err := json.Unmarshal([]byte(a.st.GetSetting(loginAlertsKey)), &v); err != nil {
		return loginAlerts{true, true, true}
	}
	return v
}

func (a *API) hLoginAlerts(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址操作")
		return
	}
	var req struct {
		Alerts struct {
			NewIP    *bool `json:"new_ip"`
			Failures *bool `json:"failures"`
			Password *bool `json:"password"`
		}
		Password, Code string
	}
	if !decodeVPS(w, r, &req) {
		return
	}
	if req.Alerts.NewIP == nil || req.Alerts.Failures == nil || req.Alerts.Password == nil {
		writeErr(w, 400, "请确认三类安全通知的开关状态")
		return
	}
	if _, ok := a.confirmAdmin(w, r, req.Password, req.Code, "security_alerts"); !ok {
		return
	}
	prefs := loginAlerts{*req.Alerts.NewIP, *req.Alerts.Failures, *req.Alerts.Password}
	b, _ := json.Marshal(prefs)
	event := requestEvent(r, "security_alerts_changed", fmt.Sprintf("已开启 %d / 3 类安全通知", prefs.count()))
	if err := a.st.SetSettingsWithAudit(map[string]string{loginAlertsKey: string(b)}, event); err != nil {
		writeErr(w, 500, "保存安全通知失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
func (v loginAlerts) count() int {
	n := 0
	for _, b := range []bool{v.NewIP, v.Failures, v.Password} {
		if b {
			n++
		}
	}
	return n
}
func (a *API) notificationTargets() []string {
	c := a.channels()
	targets := []string{}
	if c.Feishu != "" {
		targets = append(targets, "飞书")
	}
	if c.Wecom != "" {
		targets = append(targets, "企业微信")
	}
	if c.Resend != "" {
		targets = append(targets, "邮件")
	}
	if a.st.GetSetting("tg_bot_token") != "" && a.st.GetSetting("tg_chat_id") != "" {
		targets = append(targets, "Telegram")
	}
	if a.st.GetSetting("webhook_url") != "" {
		targets = append(targets, "Webhook")
	}
	return targets
}
func (a *API) processLoginAlerts(now time.Time, send func(string)) error {
	events, err := a.st.ClaimLoginAlerts(now.Unix())
	if err != nil || len(events) == 0 {
		return err
	}
	if len(a.notificationTargets()) == 0 {
		return nil
	}
	prefs := a.loginAlerts()
	var lines []string
	for _, evt := range events {
		var what string
		switch {
		case evt.Kind == "login_ok" && prefs.NewIP:
			what = "近 30 天首次从该 IP 登录"
		case evt.Kind == "login_blocked" && prefs.Failures:
			what = "验证失败达到 5 次，已临时封禁"
		case evt.Kind == "password_changed" && prefs.Password:
			what = "管理员在面板修改密码"
		case evt.Kind == "password_reset_local" && prefs.Password:
			what = "管理员在主控本机重置密码"
		default:
			continue
		}
		if ip, e := netip.ParseAddr(evt.IP); e == nil {
			what += " · " + ip.WithZone("").String()
		}
		lines = append(lines, time.Unix(evt.At, 0).Format("01-02 15:04 MST")+" "+what)
	}
	if len(lines) == 0 {
		return nil
	}
	if len(lines) > 8 {
		lines = append(lines[:8], fmt.Sprintf("另有 %d 条，请核对安全日志", len(lines)-8))
	}
	send("MMPanel 安全提醒\n" + strings.Join(lines, "\n"))
	return nil
}

func (a *API) loginAlertLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		_ = a.processLoginAlerts(time.Now(), a.notify)
		<-ticker.C
	}
}
