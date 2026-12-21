package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Destinations are read from the existing settings only. Persist a fingerprint
// so a late retry can never send a previous event to a newly configured URL.
type alertTarget struct {
	kind     string
	endpoint string
	chat     string
	extra    alertChannels
}

func (a *API) alertTargets(c alertChannels) []alertTarget {
	var targets []alertTarget
	for _, v := range []struct{ kind, url string }{{"feishu", c.Feishu}, {"wecom", c.Wecom}, {"resend", c.Resend}} {
		if v.url != "" {
			t := alertTarget{kind: v.kind, endpoint: v.url, extra: c}
			if v.kind == "resend" {
				t.chat = c.From + "\n" + c.To
			}
			targets = append(targets, t)
		}
	}
	if token, chat := a.st.GetSetting("tg_bot_token"), a.st.GetSetting("tg_chat_id"); token != "" && chat != "" {
		targets = append(targets, alertTarget{kind: "telegram", endpoint: "https://api.telegram.org/bot" + token + "/sendMessage", chat: chat})
	}
	if u := a.st.GetSetting("webhook_url"); u != "" {
		targets = append(targets, alertTarget{kind: "webhook", endpoint: u})
	}
	return targets
}

func (t alertTarget) fingerprint() string {
	b, _ := json.Marshal([]string{t.kind, t.endpoint, t.chat})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (t alertTarget) deliver(ctx context.Context, text string) (bool, string) {
	if t.kind != "telegram" && t.kind != "webhook" {
		if t.extra.send(ctx, t.kind, text) {
			return true, "渠道已确认接收"
		}
		return false, "渠道未确认，请检查配置和网络"
	}
	var payload []byte
	if t.kind == "telegram" {
		payload, _ = json.Marshal(map[string]any{"chat_id": t.chat, "text": text, "disable_web_page_preview": true})
	} else {
		payload, _ = json.Marshal(map[string]any{"text": text, "content": text, "msgtype": "text", "message": map[string]any{"text": text}})
	}
	req, err := http.NewRequestWithContext(ctx, "POST", t.endpoint, bytes.NewReader(payload))
	if err != nil {
		return false, "通知地址无效"
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false, "连接失败或请求超时"
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return false, fmt.Sprintf("渠道返回 HTTP %d", resp.StatusCode)
	}
	if t.kind == "telegram" {
		var result struct{ OK bool }
		if json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&result) != nil || !result.OK {
			return false, "Telegram 未确认接收"
		}
	}
	return true, "渠道已确认接收"
}

type alertView struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Channel   string `json:"channel"`
	State     string `json:"state"`
	At        int64  `json:"at"`
	UpdatedAt int64  `json:"updated_at"`
	Attempts  int    `json:"attempts"`
	NextAt    int64  `json:"next_at"`
	Detail    string `json:"detail"`
	Retryable bool   `json:"retryable"`
}

// Only alertView is ever returned. Pending text must be local, authenticated,
// and separate from portable snapshots. Sent records retain no message body.
type savedAlert struct {
	View         alertView
	Text, Target string
	Manual       int
}

type alertRuntime struct {
	mu      sync.Mutex
	active  map[string]bool
	warning bool
}

const (
	maxAlerts       = 200
	retryLifetime   = 24 * 60 * 60
	alertStoreError = "无法读写告警记录，请检查主控数据目录和本机密钥"
)

func alertTitle(text string) string {
	for _, v := range []struct{ marker, title string }{
		{"MMPanel 自动备份", "自动备份"}, {"MMPanel 安全", "登录与安全"},
		{"MMPanel 订阅", "订阅访问"}, {"订阅源提醒", "上游订阅"},
		{"VPS 资源", "VPS 资源"}, {"流量与续费", "流量与续费"},
		{"证书", "证书提醒"}, {"服务器「", "服务器在线状态"}, {"用户「", "用户流量"},
		{"测试消息", "渠道测试"},
	} {
		if strings.Contains(text, v.marker) {
			return v.title
		}
	}
	return "服务监控"
}

func (a *API) alertsFile() hostFile {
	return hostFile{a.dbPath + ".alerts", "history.enc", "history.key"}
}

// All accesses to this journal hold tasks.alerts.mu. No network operation
// holds that mutex. A crash after sending may leave an indeterminate result,
// which requires manual investigation instead of an automatic duplicate.
func (a *API) readAlerts() ([]savedAlert, error) {
	var records []savedAlert
	if a.dbPath == "" {
		return nil, errBackupFiles
	}
	err := a.alertsFile().read(&records)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for i := range records {
		r := &records[i]
		if r.View.State == "sending" && !a.tasks.alerts.active[r.View.ID] {
			r.View.State = "failed"
			r.View.Detail = "主控中断，投递结果未知，请先向接收方核对"
			r.View.NextAt = 0
			r.Text = ""
		}
	}
	return records, nil
}

func (a *API) writeAlerts(records []savedAlert) bool {
	q := &a.tasks.alerts
	q.warning = a.alertsFile().write(records) != nil
	return !q.warning
}

func (a *API) alertHistory(now time.Time) ([]alertView, string) {
	q := &a.tasks.alerts
	q.mu.Lock()
	defer q.mu.Unlock()
	rows, err := a.readAlerts()
	events := make([]alertView, 0, len(rows))
	warning := ""
	if err != nil || q.warning {
		warning = alertStoreError
	}
	for _, r := range rows {
		v := r.View
		v.Retryable = r.canRetry(now.Unix())
		if !v.Retryable {
			v.NextAt = 0
		}
		events = append(events, v)
	}
	return events, warning
}

func (r savedAlert) canRetry(now int64) bool {
	return r.View.State == "failed" && r.Text != "" && now < r.View.At+retryLifetime && r.Manual < 2
}

func (r *savedAlert) result(ok bool, detail string, now int64) {
	v := &r.View
	v.UpdatedAt = now
	v.NextAt = 0
	v.Detail = detail
	v.State = "failed"
	if ok {
		v.State = "sent"
	}
	if !r.canRetry(now) {
		r.Text = ""
		r.Target = ""
	} else if v.Attempts < 3 {
		delay := int64(60)
		if v.Attempts == 2 {
			delay = 300
		}
		v.NextAt = now + delay
	}
}

func (a *API) notify(text string) {
	c := a.channels()
	title := alertTitle(text)
	text = c.format(text)
	targets := a.alertTargets(c)
	// Dispatch one request per configured channel. Keep the existing callers'
	// guarantee that the generic webhook has finished before notify returns.
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Go(func() { a.sendAlert(context.Background(), target, title, text) })
	}
	wg.Wait()
}

func (a *API) sendAlert(ctx context.Context, target alertTarget, title, text string) bool {
	now := time.Now().Unix()
	ok, detail := target.deliver(ctx, text)
	r := savedAlert{View: alertView{ID: newBackupID(), Title: title, At: now, Attempts: 1, Channel: target.kind}, Target: target.fingerprint()}
	if len(text) <= 32<<10 && title != "渠道测试" {
		r.Text = text
	}
	r.result(ok, detail, time.Now().Unix())
	q := &a.tasks.alerts
	q.mu.Lock()
	defer q.mu.Unlock()
	rows, err := a.readAlerts()
	if err != nil {
		q.warning = true
		return ok
	}
	// Preserve in-flight claims until their delivery attempt resolves.
	records := []savedAlert{r}
	for _, row := range rows {
		if len(records) < maxAlerts || row.View.State == "sending" {
			records = append(records, row)
		}
	}
	a.writeAlerts(records)
	return ok
}

func (a *API) retryAlert(id string, attempts int, manual bool, now int64) (bool, string) {
	q := &a.tasks.alerts
	q.mu.Lock()
	rows, err := a.readAlerts()
	if err != nil {
		q.mu.Unlock()
		return false, alertStoreError
	}
	var claimed savedAlert
	for i := range rows {
		r := &rows[i]
		if r.View.ID != id {
			continue
		}
		if !r.canRetry(now) || r.View.Attempts != attempts || (!manual && (r.View.NextAt == 0 || r.View.NextAt > now)) {
			break
		}
		if manual {
			r.Manual++
		}
		r.View.Attempts++
		r.View.State = "sending"
		r.View.Detail = "正在补发"
		r.View.NextAt = 0
		r.View.UpdatedAt = now
		claimed = *r
		break
	}
	if claimed.View.ID == "" {
		q.mu.Unlock()
		return false, "记录已变化、过期或不可补发，请刷新"
	}
	if !a.writeAlerts(rows) {
		q.mu.Unlock()
		return false, alertStoreError
	}
	if q.active == nil {
		q.active = make(map[string]bool)
	}
	q.active[id] = true
	q.mu.Unlock()

	ok, detail := false, ""
	for _, target := range a.alertTargets(a.channels()) {
		if target.kind == claimed.View.Channel && target.fingerprint() == claimed.Target {
			ok, detail = target.deliver(context.Background(), claimed.Text)
			break
		}
	}
	if detail == "" {
		detail = "通知目标已更改或停用，已停止补发"
		claimed.View.Attempts--
		claimed.Text = ""
	}
	claimed.result(ok, detail, time.Now().Unix())
	q.mu.Lock()
	defer q.mu.Unlock()
	defer delete(q.active, id)
	rows, err = a.readAlerts()
	if err != nil {
		return true, alertStoreError
	}
	for i := range rows {
		if rows[i].View.ID == id {
			rows[i] = claimed
			if !a.writeAlerts(rows) {
				return true, alertStoreError
			}
			return true, detail
		}
	}
	return true, alertStoreError
}

func (a *API) retryDueAlerts(now int64) {
	q := &a.tasks.alerts
	q.mu.Lock()
	rows, err := a.readAlerts()
	if err != nil {
		q.mu.Unlock()
		return
	}
	changed := false
	var due []alertView
	for i := range rows {
		r := &rows[i]
		if r.View.State != "failed" {
			continue
		}
		if r.Text != "" && now >= r.View.At+retryLifetime {
			r.Text, r.Target = "", ""
			r.View.NextAt = 0
			changed = true
		}
		if r.canRetry(now) && r.View.NextAt > 0 && r.View.NextAt <= now {
			due = append(due, r.View)
		}
	}
	if changed {
		a.writeAlerts(rows)
	}
	q.mu.Unlock()
	for i := len(due) - 1; i >= max(0, len(due)-8); i-- {
		if !a.writes.TryRLock() {
			return
		}
		if !a.updating.Load() {
			a.retryAlert(due[i].ID, due[i].Attempts, false, now)
		}
		a.writes.RUnlock()
	}
}

func (a *API) alertRetryLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for now := range ticker.C {
		if a.st.DB().Ping() != nil {
			return
		}
		a.retryDueAlerts(now.Unix())
	}
}

func (a *API) hRetryAlert(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址在面板内补发")
		return
	}
	var req struct {
		Password, Code string
		Attempts       int
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || req.Attempts < 1 {
		writeErr(w, 400, "请核对要补发的记录")
		return
	}
	if _, ok := a.confirmAdmin(w, r, req.Password, req.Code, "alert_retry"); !ok {
		return
	}
	accepted, detail := a.retryAlert(r.PathValue("id"), req.Attempts, true, time.Now().Unix())
	if !accepted {
		writeErr(w, 409, detail)
		return
	}
	a.audit(r, "alert_retry", detail)
	writeJSON(w, map[string]any{"ok": true, "detail": detail})
}
