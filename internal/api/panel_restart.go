package api

import (
	"encoding/json"
	"io"
	"net/http"

	"mmpanel/internal/update"
)

type panelRestart struct {
	Listener *listenerInfo `json:"listener"`
	Cert     string        `json:"tls_cert_name"`
	URL      string        `json:"panel_url"`
	Required bool          `json:"required"`
	Disabled string        `json:"disabled"`
	TOTP     bool          `json:"totp"`
	OK       bool          `json:"ok"`
}

// Called under bindingsMu for both preview and confirmation. Restarting the
// web server can only apply the saved protocol on the existing main socket.
func (a *API) panelRestartPlan() panelRestart {
	l := a.listener.Load()
	name, certErr := a.st.ReadSetting("tls_cert_name")
	url, urlErr := a.st.ReadSetting(panelBaseKey)
	p := panelRestart{OK: true, Listener: l, Cert: name, URL: url, TOTP: a.totpEnabled()}
	switch {
	case certErr != nil || urlErr != nil || l == nil:
		p.Disabled = "无法读取面板监听或证书配置，请刷新后重试"
	case l.HTTPSAddress != "" || l.TLS == (name != ""):
		p.Disabled = "当前面板协议没有变化，无需重启"
	default:
		p.Required = true
		p.Disabled = a.panelRestartBlocker(p)
	}
	return p
}

func (a *API) panelRestartBlocker(p panelRestart) string {
	if p.Listener.restart == nil || a.updating.Load() {
		return "面板正在启动或更新，请稍后刷新"
	}
	if state, err := update.Read(update.Dir(a.dbPath)); err != nil || state.Pending != nil {
		return "请先检查并完成主控更新"
	}
	if err := a.validatePanelCert(p.Cert, p.URL); err != nil {
		return err.Error()
	}
	return ""
}

func (a *API) hPanelRestart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cert     *string `json:"tls_cert_name"`
		URL      *string `json:"panel_url"`
		Password string  `json:"password"`
		Code     string  `json:"code"`
	}
	if r.Method == http.MethodPost {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		d.DisallowUnknownFields()
		if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || req.Cert == nil || req.URL == nil {
			writeErr(w, 400, "请重新核对已保存的面板地址和证书")
			return
		}
	}
	a.bindingsMu.Lock()
	defer a.bindingsMu.Unlock()
	p := a.panelRestartPlan()
	if r.Method != http.MethodPost {
		writeJSON(w, p)
		return
	}
	if p.Disabled != "" {
		writeErr(w, 409, p.Disabled)
		return
	}
	if *req.Cert != p.Cert || *req.URL != p.URL {
		writeErr(w, 409, "面板地址或证书已变化，请刷新后重新确认")
		return
	}
	who, ok := a.confirmAdmin(w, r, req.Password, req.Code, "panel_restart")
	if !ok {
		return
	}
	// Invalidate this generation before scheduling its graceful shutdown.
	pending := *p.Listener
	pending.restart = nil
	if !a.listener.CompareAndSwap(p.Listener, &pending) {
		writeErr(w, 409, "面板监听已变化，请刷新后重试")
		return
	}
	a.st.AddSecurityEvent(clientIP(r), "panel_restart", who, "")
	writeJSON(w, map[string]bool{"ok": true})
	p.Listener.restart(p.Cert)
}
