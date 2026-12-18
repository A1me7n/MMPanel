package api

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"time"

	"mmpanel/internal/store"
)

const hourSeconds int64 = 3600

// This is the only renewal data persisted in settings. Provider responses
// may contain secrets. Only expose errors translated by renewOne.
type renewalRecord struct {
	Paused      bool   `json:"paused"`
	LastAttempt int64  `json:"last_attempt,omitempty"`
	LastSuccess int64  `json:"last_success,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	RetryAt     int64  `json:"retry_at,omitempty"`
	Failures    int    `json:"failures,omitempty"`
	ReviewNodes bool   `json:"review_nodes,omitempty"`
	LastAlert   int64  `json:"last_alert,omitempty"`
}

type renewalStatus struct {
	renewalRecord
	DueAt          int64   `json:"due_at"`
	NextAt         int64   `json:"next_at,omitempty"`
	ManualAfter    int64   `json:"manual_after,omitempty"`
	Problem        string  `json:"problem,omitempty"`
	Busy           bool    `json:"busy"`
	PendingServers []int64 `json:"pending_servers,omitempty"`
}

type certEntry struct {
	store.Cert
	Renewal *renewalStatus `json:"renewal,omitempty"`
	WarnAt  int64          `json:"warn_at"`
}

// Adapt to the actual certificate lifetime, including short-lived IP
// profiles. A fixed calendar threshold can continuously renew short certs.
func certWindows(input store.CertificateRenewalInput) (due, warn int64) {
	end := input.NotAfter
	if block, _ := pem.Decode(input.Chain); block != nil {
		if leaf, err := x509.ParseCertificate(block.Bytes); err == nil {
			span := leaf.NotAfter.Unix() - leaf.NotBefore.Unix()
			if span > 0 {
				if span < 10*24*hourSeconds {
					return end - span/2, end - min(span/4, 24*hourSeconds)
				}
				return end - span/3, end - min(span/4, 7*24*hourSeconds)
			}
		}
	}
	// Retain an opportunity to recover a malformed legacy certificate.
	return end - 48*hourSeconds, end - 24*hourSeconds
}

func (a *API) renewalEntries(id int64) ([]certEntry, error) {
	items, err := a.st.CertificateRenewals(id)
	if err != nil {
		return nil, err
	}
	out := make([]certEntry, 0, len(items))
	for _, input := range items {
		due, warn := certWindows(input)
		c := certEntry{Cert: input.Cert, WarnAt: warn}
		if c.Source == "acme" || c.Source == "acme-http" {
			s := &renewalStatus{DueAt: due}
			if input.State != "" && json.Unmarshal([]byte(input.State), &s.renewalRecord) != nil {
				s.renewalRecord = renewalRecord{Paused: true, LastError: "续期记录异常，已暂停。请核对证书后重新开启"}
			}
			_, s.Busy = a.renewals.Load(c.ID)
			if s.ReviewNodes {
				users, ok := a.deployedCertUsers(c.Name, s.LastSuccess)
				s.PendingServers = users
				s.ReviewNodes = !ok || len(users) > 0
			}
			switch {
			case c.NotAfter <= 0:
				s.Problem = "缺少有效期，请重新签发"
			case !input.HasMetadata:
				s.Problem = "缺少续期信息，请按原名称重新申请"
			case input.MissingCF:
				s.Problem = "请在域名管理中重新连接 Cloudflare 令牌"
			}
			if !s.Paused && c.NotAfter > 0 {
				s.NextAt = max(s.DueAt, s.RetryAt)
			}
			if s.LastAttempt > 0 {
				s.ManualAfter = max(s.LastAttempt+300, min(s.DueAt, s.LastSuccess+24*hourSeconds))
			}
			c.Renewal = s
		}
		out = append(out, c)
	}
	return out, nil
}

func (a *API) saveRenewal(c certEntry) error {
	data, err := json.Marshal(c.Renewal.renewalRecord)
	if err != nil {
		return err
	}
	return a.st.SetCertificateRenewal(c.ID, string(data))
}

// Serialize a slow CA request, replacement, deletion and policy changes for
// each certificate. A manual request can outlive its HTTP connection.
func (a *API) reserveCert(w http.ResponseWriter, id int64) bool {
	if _, busy := a.renewals.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "证书正在更新，请稍后刷新")
		return false
	}
	if a.updating.Load() {
		a.renewals.Delete(id)
		writeErr(w, 503, "主控正在更新，请稍后重试")
		return false
	}
	return true
}

type renewalRequest struct {
	NotAfter int64 `json:"not_after"`
	Enabled  *bool `json:"enabled"`
	Confirm  bool  `json:"confirm"`
}

func (a *API) hRenewalPolicy(w http.ResponseWriter, r *http.Request) {
	a.renewalAction(w, r, false)
}

func (a *API) hRenewNow(w http.ResponseWriter, r *http.Request) {
	a.renewalAction(w, r, true)
}

func (a *API) renewalAction(w http.ResponseWriter, r *http.Request, manual bool) {
	id := idParam(r)
	var req renewalRequest
	if id <= 0 || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil ||
		req.NotAfter <= 0 || (manual && !req.Confirm) || (!manual && req.Enabled == nil) {
		writeErr(w, 400, "请确认本次操作和证书有效期")
		return
	}
	if !a.reserveCert(w, id) {
		return
	}
	background := false
	defer func() {
		if !background {
			a.renewals.Delete(id)
		}
	}()
	items, err := a.renewalEntries(id)
	if err != nil {
		writeErr(w, 500, "读取续期设置失败")
		return
	}
	if len(items) != 1 {
		writeErr(w, 404, "证书不存在")
		return
	}
	c := items[0]
	s := c.Renewal
	switch {
	case req.NotAfter != c.NotAfter:
		writeErr(w, 409, store.ErrCertificateChanged.Error())
	case s == nil:
		writeErr(w, 409, "手动上传的证书请更新 PEM 文件或重新申请")
	case !manual:
		s.Paused = !*req.Enabled
		if a.saveRenewal(c) != nil {
			writeErr(w, 500, "续期设置保存失败")
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	case s.Problem != "":
		writeErr(w, 409, s.Problem)
	case s.ManualAfter > time.Now().Unix():
		writeErr(w, 429, "该证书刚刚申请过，请稍后再试")
	default:
		if a.startRenewal(c) != nil {
			writeErr(w, 500, "无法保存任务状态，未提交续期")
			return
		}
		background = true
		go a.finishRenewal(c)
		writeJSON(w, map[string]any{"ok": true, "started": true})
	}
}

func (a *API) acmeRenewLoop() {
	// Allow agents to reconnect following a master restart.
	time.Sleep(time.Minute)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		a.renewCerts()
		<-t.C
	}
}

func (a *API) renewCerts() {
	list, err := a.renewalEntries(0)
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, c := range list {
		s := c.Renewal
		if s == nil || s.NextAt <= 0 || s.NextAt > now {
			continue
		}
		if _, busy := a.renewals.LoadOrStore(c.ID, struct{}{}); busy {
			continue
		}
		if a.updating.Load() {
			a.renewals.Delete(c.ID)
			return
		}
		// Earlier orders in this scan may have taken minutes. Check again
		// after reserving to honor a concurrent pause, renewal or deletion.
		current, err := a.renewalEntries(c.ID)
		if err != nil || len(current) != 1 || current[0].Renewal == nil ||
			current[0].Renewal.NextAt <= 0 || current[0].Renewal.NextAt > now || a.startRenewal(current[0]) != nil {
			a.renewals.Delete(c.ID)
			continue
		}
		a.finishRenewal(current[0])
	}
}

func (a *API) startRenewal(c certEntry) error {
	s := c.Renewal
	s.LastAttempt = time.Now().Unix()
	// If the master stops during issuance, do not resubmit immediately on
	// restart. The UI displays the running state until the lock is released.
	s.RetryAt = s.LastAttempt + hourSeconds
	s.LastError = "上次续期中断，请核对证书有效期和部署记录"
	return a.saveRenewal(c)
}

func (a *API) finishRenewal(c certEntry) {
	defer a.renewals.Delete(c.ID)
	s := c.Renewal
	var err error
	if s.Problem != "" {
		err = errors.New(s.Problem)
	} else {
		err = a.renewOne(c.Cert)
	}
	now := time.Now().Unix()
	var message string
	if err != nil {
		s.LastError = err.Error()
		s.Failures = min(max(s.Failures, 0), 4) + 1
		s.RetryAt = now + min(int64(1)<<(s.Failures-1), 12)*hourSeconds
		if s.LastAlert+24*hourSeconds <= now {
			message = fmt.Sprintf("⚠️ MMPanel 证书「%s」续期失败，%s", c.Name, s.LastError)
			s.LastAlert = now
		}
	} else {
		s.LastSuccess, s.LastError, s.RetryAt, s.Failures, s.LastAlert = now, "", 0, 0, 0
		s.ReviewNodes = !a.redeployCertUsers(c.Name)
		message = fmt.Sprintf("✅ MMPanel 证书「%s」已续期", c.Name)
		if s.ReviewNodes {
			message += "，有节点未能同步，请复核部署"
		}
	}
	if a.saveRenewal(c) != nil {
		message = fmt.Sprintf("⚠️ MMPanel 证书「%s」续期记录保存失败，请核对证书库和部署回执", c.Name)
	}
	if message != "" {
		a.notify(message)
	}
}
