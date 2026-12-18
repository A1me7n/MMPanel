package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// tgNotify 发 Telegram 通知（没配置则静默）
func (a *API) tgNotify(text string) {
	token := a.st.GetSetting("tg_bot_token")
	chat := a.st.GetSetting("tg_chat_id")
	if token == "" || chat == "" {
		return
	}
	payload, _ := json.Marshal(map[string]any{"chat_id": chat, "text": text, "disable_web_page_preview": true})
	req, err := http.NewRequest("POST", fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", token), bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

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
	if err := a.st.SetSettings(updates); err != nil {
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
	a.tgNotify("✅ MMPanel 测试消息：通知已接通")
	writeJSON(w, map[string]any{"ok": true})
}

// certExpiryLoop 每天检查一次证书到期
func (a *API) certExpiryLoop() {
	check := func() {
		list, err := a.renewalEntries(0)
		if err != nil {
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
	}
	check()
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for range t.C {
		check()
	}
}
