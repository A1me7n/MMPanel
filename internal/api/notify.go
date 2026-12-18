package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"mmpanel/internal/store"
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
	writeJSON(w, map[string]any{"ok": true,
		"tg_bot_token": a.st.GetSetting("tg_bot_token"),
		"tg_chat_id":   a.st.GetSetting("tg_chat_id"),
		"webhook_url":  a.st.GetSetting("webhook_url"),
		"totp_enabled": a.totpEnabled(),
		"mcp_token":    a.mcpToken(),
		"tls_cert_name": a.st.GetSetting("tls_cert_name"),
	})
}

func (a *API) hSetSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TgBotToken  string `json:"tg_bot_token"`
		TgChatID    string `json:"tg_chat_id"`
		WebhookURL  string `json:"webhook_url"`
		TLSCertName string `json:"tls_cert_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if v := strings.TrimSpace(req.TgBotToken); v != "" {
		_ = a.st.SetSetting("tg_bot_token", v)
	}
	if strings.TrimSpace(req.TgChatID) != "" {
		_ = a.st.SetSetting("tg_chat_id", strings.TrimSpace(req.TgChatID))
	}
	_ = a.st.SetSetting("webhook_url", strings.TrimSpace(req.WebhookURL))
	_ = a.st.SetSetting("tls_cert_name", strings.TrimSpace(req.TLSCertName))
	writeJSON(w, map[string]any{"ok": true})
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
		list, err := a.st.ListCerts()
		if err != nil {
			return
		}
		now := time.Now().Unix()
		for _, c := range list {
			if c.NotAfter > 0 && c.NotAfter-now < 7*86400 && c.NotAfter > now {
				a.tgNotify(fmt.Sprintf("⚠️ MMPanel: 证书 %s (%s) 将在 %d 天后过期", c.Name, c.Domain, (c.NotAfter-now)/86400))
			}
		}
	}
	check()
	t := time.NewTicker(24 * time.Hour)
	for range t.C {
		check()
	}
}

var _ = store.Cert{}
