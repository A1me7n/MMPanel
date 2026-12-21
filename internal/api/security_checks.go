package api

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mmpanel/internal/store"
)

type securityCheck struct {
	Key    string `json:"key"`
	State  string `json:"state"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Link   string `json:"link"`
}

type securityAgent struct {
	ID          int64                  `json:"id"`
	Name        string                 `json:"name"`
	Online      bool                   `json:"online"`
	MonitorOnly bool                   `json:"monitor_only"`
	Permissions store.AgentPermissions `json:"permissions"`
	Unreadable  bool                   `json:"unreadable"`
}

func (a *API) securityAgents() ([]securityAgent, error) {
	servers, err := a.st.ListAgentAccess()
	if err != nil {
		return nil, err
	}
	list := make([]securityAgent, 0, len(servers))
	for _, s := range servers {
		c := a.hub.Get(s.ID)
		watch := s.MonitorOnly
		if c != nil {
			watch = c.readOnly()
		}
		list = append(list, securityAgent{s.ID, s.Name, c != nil, watch, s.Permissions, s.Unreadable})
	}
	return list, nil
}

// Inspect stored settings and live local listeners only. No network probing
// or guesses about an upstream firewall, Cloudflare policy or edge certificate.
func (a *API) hSecurityCenter(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	var checks []securityCheck
	add := func(key, state, title, detail, link string) {
		checks = append(checks, securityCheck{key, state, title, detail, link})
	}
	totp := a.totpEnabled()
	if totp {
		add("totp", "ok", "两步验证", "管理员登录需要动态验证码。", "settings")
	} else {
		add("totp", "risk", "两步验证", "尚未开启。请在系统设置中绑定验证器。", "settings")
	}
	scheme := vpsScheme(r)
	switch scheme {
	case "https":
		add("browser", "ok", "当前连接", "已通过 HTTPS 或已验证的托管 Tunnel 访问。", "domains")
	case "http":
		add("browser", "info", "当前连接", "当前为本机回环访问，远程管理请使用 HTTPS。", "domains")
	default:
		add("browser", "risk", "当前连接", "无法确认 HTTPS。请改用 HTTPS 或可信的本机入口。", "domains")
	}
	l := a.listener.Load()
	switch {
	case l == nil:
		add("listener", "info", "主控监听", "未获取到实际监听信息。", "settings")
	case l.Loopback:
		add("listener", "ok", "主控监听", "主入口仅监听本机回环地址。", "settings")
	case l.SetupHTTPS:
		add("listener", "warn", "主控监听", "临时 IP 入口仍在使用。迁移 Agent 和订阅后再关闭。", "domains")
	case !l.TLS:
		add("listener", "risk", "主控监听", "HTTP 主入口监听非回环地址，请核对安全组和反向代理。", "domains")
	default:
		add("listener", "warn", "主控监听", "HTTPS 主入口监听非回环地址，请核对访问范围。", "domains")
	}
	if l != nil && l.HTTPSAddress != "" {
		switch {
		case !l.HTTPSActive || l.HTTPSError != "":
			add("origin", "warn", "独立 HTTPS 回源", "入口未就绪，请检查证书与端口。", "domains")
		case l.HTTPSLoopback:
			add("origin", "ok", "独立 HTTPS 回源", "仅监听回环地址。", "domains")
		default:
			add("origin", "warn", "独立 HTTPS 回源", "仍有独立回源入口，请确认防火墙仅允许所需来源。", "domains")
		}
	}
	enabled, err := a.st.AllowlistEnabled()
	if err != nil {
		writeErr(w, 500, "无法读取访问策略")
		return
	}
	if enabled {
		add("access", "ok", "管理 IP 白名单", "已限制管理入口的来源地址。", "access")
	} else {
		add("access", "info", "管理 IP 白名单", "未启用。若有固定出口 IP，可在访问控制中限制访问。", "access")
	}
	certs, err := a.renewalEntries(0)
	if err != nil {
		writeErr(w, 500, "读取证书状态失败")
		return
	}
	expired, warn, unknown := 0, 0, 0
	for _, c := range certs {
		switch {
		case c.NotAfter <= 0:
			unknown++
		case c.NotAfter <= now:
			expired++
		case now >= c.WarnAt || c.Renewal != nil && (c.Renewal.Problem != "" || c.Renewal.LastError != ""):
			warn++
		}
	}
	state := "ok"
	detail := fmt.Sprintf("管理 %d 张证书，%d 张已过期，%d 张需检查续期，%d 张有效期未知。", len(certs), expired, warn, unknown)
	switch {
	case len(certs) == 0:
		state = "info"
		detail = "没有本地托管证书。外部代理的证书请在服务商处核对。"
	case expired > 0:
		state = "risk"
	case warn+unknown > 0:
		state = "warn"
	}
	add("certs", state, "本地证书", detail, "certs")
	state, detail = "info", "请在主控机核对数据库和数据目录的访问权限。"
	if runtime.GOOS != "windows" && a.dbPath != "" {
		dir, e1 := os.Lstat(filepath.Dir(a.dbPath))
		file, e2 := os.Lstat(a.dbPath)
		if e1 == nil && e2 == nil && dir.IsDir() && file.Mode().IsRegular() {
			state, detail = "ok", "数据目录仅允许所属账号访问。"
			if dir.Mode().Perm()&0077 != 0 || file.Mode().Perm()&0022 != 0 {
				state, detail = "warn", "请核对目录和数据库权限，避免其他系统账号读写敏感数据。"
			}
		}
	}
	add("files", state, "数据目录", detail, "settings")
	if raw := a.st.GetSetting("webhook_url"); raw != "" {
		u, e := url.Parse(raw)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			add("webhook", "risk", "通知地址", "Webhook 未使用有效的 HTTPS 地址或包含用户信息，请检查接收地址。", "settings")
		} else {
			add("webhook", "ok", "通知地址", "Webhook 使用 HTTPS，接收方和送达情况需单独核对。", "settings")
		}
	}
	var sensitive []string
	for _, k := range []struct{ key, label string }{{"cf_api_token", "Cloudflare"}, {"mcp_token", "MCP"}, {"tg_bot_token", "Telegram"}, {"webhook_url", "Webhook"}} {
		if a.st.GetSetting(k.key) != "" {
			sensitive = append(sensitive, k.label)
		}
	}
	detail = "数据库包含管理凭据，请加密下载并妥善保存。"
	if len(sensitive) > 0 {
		detail = "已配置 " + strings.Join(sensitive, "、") + "。请按需保留凭据，下载备份时选择加密。"
	}
	add("secrets", "info", "敏感配置", detail, "settings")
	targets := a.notificationTargets()
	alerts := a.loginAlerts()
	state, detail = "ok", "已开启全部三类提醒，请通过对应渠道测试送达。"
	if len(targets) == 0 {
		state, detail = "warn", "未配置接收渠道，当前只能在日志中查看事件。"
	} else if alerts.count() != 3 {
		state, detail = "warn", fmt.Sprintf("已开启 %d / 3 类安全通知。", alerts.count())
	}
	add("alerts", state, "安全通知", detail, "alerts")
	agents, err := a.securityAgents()
	if err != nil {
		writeErr(w, 500, "无法读取 Agent 权限")
		return
	}
	managed, terminal, unreadable := 0, 0, 0
	for _, agent := range agents {
		if agent.Unreadable {
			unreadable++
			continue
		}
		if agent.MonitorOnly {
			continue
		}
		managed++
		if agent.Permissions.Terminal {
			terminal++
		}
	}
	state = "info"
	detail = fmt.Sprintf("主控允许在 %d 台服务器上使用终端。统计已排除仅监控设备，实际连接仍需 VPS 本机授权。", terminal)
	if managed == 0 {
		detail = "目前没有可管理的服务器。仅监控设备不执行管理操作。"
	}
	if unreadable > 0 {
		state, detail = "warn", fmt.Sprintf("有 %d 台服务器权限无法读取，已限制操作。", unreadable)
	}
	add("agents", state, "Agent 权限", detail, "agents")
	writeJSON(w, map[string]any{"ok": true, "at": now, "secure": scheme != "", "totp": totp, "checks": checks, "targets": targets, "alerts": alerts, "agents": agents})
}
