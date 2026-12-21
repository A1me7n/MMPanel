package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mmpanel/internal/store"
)

func (a *API) hGetSettings(w http.ResponseWriter, r *http.Request) {
	limits := a.resourceLimits()
	writeJSON(w, map[string]any{"ok": true,
		"tg_bot_token":  a.st.GetSetting("tg_bot_token"),
		"tg_chat_id":    a.st.GetSetting("tg_chat_id"),
		"webhook_url":   a.st.GetSetting("webhook_url"),
		"totp_enabled":  a.totpEnabled(),
		"mcp_token":     a.mcpToken(),
		"listener":      a.listener.Load(),
		"tls_cert_name": a.st.GetSetting("tls_cert_name"),
		"alert_cpu":     limits[0],
		"alert_memory":  limits[1],
		"alert_disk":    limits[2],
	})
}

func (a *API) hSetSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TgBotToken  *string `json:"tg_bot_token"`
		TgChatID    *string `json:"tg_chat_id"`
		WebhookURL  *string `json:"webhook_url"`
		TLSCertName *string `json:"tls_cert_name"`
		AlertCPU    *int    `json:"alert_cpu"`
		AlertMemory *int    `json:"alert_memory"`
		AlertDisk   *int    `json:"alert_disk"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	// 只更新表单提交的字段。显式提交空字符串表示清除。
	updates := make(map[string]string)
	for i, value := range []*int{req.AlertCPU, req.AlertMemory, req.AlertDisk} {
		if value == nil {
			continue
		}
		if *value < 0 || *value > 100 {
			writeErr(w, 400, resourceNames[i]+" 告警阈值必须是 0 到 100 之间的整数")
			return
		}
		updates[resourceKeys[i]] = strconv.Itoa(*value)
	}
	for key, value := range map[string]*string{
		"tg_bot_token": req.TgBotToken, "tg_chat_id": req.TgChatID,
		"webhook_url": req.WebhookURL, "tls_cert_name": req.TLSCertName,
	} {
		if value != nil {
			updates[key] = strings.TrimSpace(*value)
		}
	}
	if name, ok := updates["tls_cert_name"]; ok {
		a.bindingsMu.Lock()
		defer a.bindingsMu.Unlock()
		if err := a.validatePanelCert(name, a.st.GetSetting(panelBaseKey)); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	var event store.SecurityEvent
	for _, key := range []string{"tg_bot_token", "tg_chat_id", "webhook_url"} {
		if value, ok := updates[key]; ok && value != a.st.GetSetting(key) {
			event = requestEvent(r, "notification_channels", "系统通知设置")
			break
		}
	}
	if err := a.st.SetSettingsWithAudit(updates, event); err != nil {
		writeErr(w, 500, "保存设置失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "listener": a.listener.Load()})
}

func (a *API) hTestNotify(w http.ResponseWriter, r *http.Request) {
	if a.st.GetSetting("tg_bot_token") == "" || a.st.GetSetting("tg_chat_id") == "" {
		writeErr(w, 400, "还没配置 Telegram bot token / chat id")
		return
	}
	for _, target := range a.alertTargets(alertChannels{}) {
		if target.kind == "telegram" && a.sendAlert(r.Context(), target, "渠道测试", "✅ MMPanel 测试消息：通知已接通") {
			writeJSON(w, map[string]any{"ok": true})
			return
		}
	}
	writeErr(w, 502, "Telegram 未确认接收，请核对已保存的配置")
}

// certExpiryLoop 每天检查一次证书到期
func (a *API) certExpiryLoop() {
	check := func() {
		a.taskBegin("expiry", time.Now().Add(24*time.Hour))
		list, err := a.renewalEntries(0)
		if err != nil {
			a.taskDone("expiry", "读取证书失败", true)
			return
		}
		now := time.Now().Unix()
		for _, c := range list {
			if c.NotAfter > 0 && now >= c.WarnAt {
				remaining := "已过期"
				if c.NotAfter > now {
					remaining = fmt.Sprintf("将在 %d 小时内过期", (c.NotAfter-now+3599)/3600)
				}
				a.notify(fmt.Sprintf("⚠️ MMPanel 证书「%s」%s，请检查证书管理中的续期状态", c.Name, remaining))
			}
		}
		a.taskDone("expiry", fmt.Sprintf("本轮已检查 %d 张证书", len(list)), false)
	}
	check()
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for range t.C {
		check()
	}
}
