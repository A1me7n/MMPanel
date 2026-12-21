package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

const channelSetting = "watch_channels"

type alertChannels struct {
	Feishu   string `json:"feishu"`
	Wecom    string `json:"wecom"`
	Resend   string `json:"resend"`
	From     string `json:"from"`
	To       string `json:"to"`
	Template string `json:"template"`
}

var channelID = regexp.MustCompile(`^[A-Za-z0-9_-]{6,160}$`)

func (c alertChannels) valid() bool {
	if c.Feishu != "" && (!strings.HasPrefix(c.Feishu, "https://open.feishu.cn/open-apis/bot/v2/hook/") || !channelID.MatchString(strings.TrimPrefix(c.Feishu, "https://open.feishu.cn/open-apis/bot/v2/hook/"))) {
		return false
	}
	if c.Wecom != "" && (!strings.HasPrefix(c.Wecom, "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=") || !channelID.MatchString(strings.TrimPrefix(c.Wecom, "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key="))) {
		return false
	}
	if c.Resend != "" {
		if !channelID.MatchString(c.Resend) {
			return false
		}
		for _, s := range []string{c.From, c.To} {
			addr, err := mail.ParseAddress(s)
			if err != nil || addr.Address != s || len(s) > 254 {
				return false
			}
		}
	}
	return c.Template == "" || (len(c.Template) <= 1024 && strings.Contains(c.Template, "{message}"))
}

func (a *API) channels() alertChannels {
	var c alertChannels
	if json.Unmarshal([]byte(a.st.GetSetting(channelSetting)), &c) != nil || !c.valid() {
		return alertChannels{}
	}
	return c
}

func (a *API) hChannels(w http.ResponseWriter, r *http.Request) {
	if r.Method == "PUT" && vpsScheme(r) == "" {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址配置通知渠道")
		return
	}
	a.watch.settings.Lock()
	defer a.watch.settings.Unlock()
	c := a.channels()
	if r.Method == "PUT" {
		var q struct {
			Feishu   *string `json:"feishu"`
			Wecom    *string `json:"wecom"`
			Resend   *string `json:"resend"`
			From     *string `json:"from"`
			To       *string `json:"to"`
			Template *string `json:"template"`
		}
		if !cfDecode(w, r, &q) {
			return
		}
		for dst, v := range map[*string]*string{&c.Feishu: q.Feishu, &c.Wecom: q.Wecom, &c.Resend: q.Resend, &c.From: q.From, &c.To: q.To, &c.Template: q.Template} {
			if v != nil {
				*dst = strings.TrimSpace(*v)
			}
		}
		if !c.valid() {
			writeErr(w, 400, "请核对官方机器人地址、邮件密钥及收发邮箱。模板须包含 {message}")
			return
		}
		raw, _ := json.Marshal(c)
		if a.st.SetSetting(channelSetting, string(raw)) != nil {
			writeErr(w, 500, "保存通知配置失败")
			return
		}
	}
	writeJSON(w, map[string]any{"ok": true, "secure": vpsScheme(r) != "", "feishu": c.Feishu != "", "wecom": c.Wecom != "", "resend": c.Resend != "", "from": c.From, "to": c.To, "template": c.Template})
}

func (c alertChannels) format(text string) string {
	if c.Template == "" {
		return text
	}
	return strings.NewReplacer("{message}", text, "{time}", time.Now().Format(time.RFC3339), "{version}", Version).Replace(c.Template)
}

func (c alertChannels) request(ctx context.Context, kind, text string) (*http.Request, error) {
	var endpoint string
	var body any
	switch kind {
	case "feishu":
		endpoint = c.Feishu
		body = map[string]any{"msg_type": "text", "content": map[string]string{"text": text}}
	case "wecom":
		endpoint = c.Wecom
		body = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
	case "resend":
		if c.Resend != "" {
			endpoint = "https://api.resend.com/emails"
		}
		body = map[string]any{"from": c.From, "to": []string{c.To}, "subject": "MMPanel · 监控通知", "text": text}
	}
	if endpoint == "" || !c.valid() {
		return nil, errors.New("未配置此渠道")
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if kind == "resend" {
		req.Header.Set("Authorization", "Bearer "+c.Resend)
	}
	return req, nil
}

func channelAccepted(kind string, r io.Reader) bool {
	var result struct {
		ID      string `json:"id"`
		Code    *int   `json:"code"`
		Legacy  *int   `json:"StatusCode"`
		ErrCode *int   `json:"errcode"`
	}
	if json.NewDecoder(io.LimitReader(r, 32768)).Decode(&result) != nil {
		return false
	}
	switch kind {
	case "feishu":
		return result.Code != nil && *result.Code == 0 || result.Code == nil && result.Legacy != nil && *result.Legacy == 0
	case "wecom":
		return result.ErrCode != nil && *result.ErrCode == 0
	case "resend":
		return result.ID != ""
	}
	return false
}

func (c alertChannels) send(parent context.Context, kind, text string) bool {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	req, err := c.request(ctx, kind, text)
	if err != nil {
		return false
	}
	net, err := publicNetwork()
	if err != nil {
		return false
	}
	res, err := net.publicRequest(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode/100 == 2 && channelAccepted(kind, res.Body)
}

func (a *API) hChannelTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	c := a.channels()
	if !c.send(r.Context(), req.Kind, c.format("MMPanel 测试消息")) {
		writeErr(w, 502, "渠道未确认接收，请检查保存的配置、网络和机器人安全设置")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (c alertChannels) sendExtra(text string) {
	if c.Feishu != "" {
		go c.send(context.Background(), "feishu", text)
	}
	if c.Wecom != "" {
		go c.send(context.Background(), "wecom", text)
	}
	if c.Resend != "" {
		go c.send(context.Background(), "resend", text)
	}
}
