package api

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"mmpanel/internal/update"
)

func (a *API) hUpdateStatus(w http.ResponseWriter, r *http.Request) {
	reason := update.Disabled()
	st, err := update.Read(update.Dir(a.dbPath))
	if err != nil {
		reason = err.Error()
	}
	if status, err := a.st.RestoreStatus(); err != nil || status.Plan != nil {
		reason = "请先完成或取消现有的数据库恢复计划。"
	}
	var port string
	var setupHTTPS bool
	if l := a.listener.Load(); l != nil && !l.TLS {
		// The SSH example forwards to 127.0.0.1 over HTTP.
		host, p, err := net.SplitHostPort(l.Address)
		if err == nil && (host == "127.0.0.1" || setupLoopback(l.Address) != "") {
			port = p
		}
		setupHTTPS = l.SetupHTTPS
	}
	writeJSON(w, map[string]any{
		"ok": true, "version": Version, "os": runtime.GOOS, "arch": runtime.GOARCH,
		"disabled": reason, "configured": os.Getenv("MMPANEL_GITHUB_TOKEN") != "",
		"state": st, "busy": a.updating.Load(), "totp": a.totpEnabled(),
		"panel_port": port, "setup_https": setupHTTPS,
	})
}

type updateRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
	Code     string `json:"code"`
	update.Image
}

func readUpdate(w http.ResponseWriter, r *http.Request) (updateRequest, bool) {
	var req updateRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "请重新检查更新信息")
		return req, false
	}
	req.Token = strings.TrimSpace(req.Token)
	if req.Token == "" {
		req.Token = strings.TrimSpace(os.Getenv("MMPANEL_GITHUB_TOKEN"))
	}
	if len(req.Token) > 1024 || strings.ContainsAny(req.Token, " \t\r\n") {
		writeErr(w, 400, "请检查 GitHub 令牌的格式")
		return req, false
	}
	return req, true
}

func (a *API) hCheckUpdate(w http.ResponseWriter, r *http.Request) {
	req, ok := readUpdate(w, r)
	if !ok {
		return
	}
	if !a.checking.CompareAndSwap(false, true) {
		writeErr(w, 429, "正在检查更新，请稍候")
		return
	}
	defer a.checking.Store(false)
	src := update.Source{Token: req.Token}
	v, err := src.Latest(r.Context())
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "current": Version, "latest": v, "available": v.NewerThan(Version)})
}

func (a *API) hApplyUpdate(w http.ResponseWriter, r *http.Request) {
	req, ok := readUpdate(w, r)
	if !ok {
		return
	}
	if why := update.Disabled(); why != "" {
		writeErr(w, 409, why)
		return
	}
	if !a.writes.TryLock() {
		writeErr(w, 409, "还有操作正在进行，请稍后重试")
		return
	}
	defer a.writes.Unlock()
	if !a.backupMu.TryLock() {
		writeErr(w, 409, "正在处理其他更新或恢复操作")
		return
	}
	defer a.backupMu.Unlock()
	if status, err := a.st.RestoreStatus(); err != nil || status.Plan != nil {
		writeErr(w, 409, "请先完成或取消数据库恢复计划")
		return
	}
	who, ok := a.confirmAdmin(w, r, req.Password, req.Code, "update")
	if !ok {
		return
	}
	if !a.updating.CompareAndSwap(false, true) {
		writeErr(w, 409, "正在更新，请稍候")
		return
	}
	src := update.Source{Token: req.Token}
	busy := false
	a.renewals.Range(func(_, _ any) bool { busy = true; return false })
	if busy {
		a.updating.Store(false)
		writeErr(w, 409, "证书正在更新，请在完成后重试")
		return
	}
	if err := src.Stage(r.Context(), update.Dir(a.dbPath), Version, req.Image, a.st.Snapshot); err != nil {
		a.updating.Store(false)
		a.st.AddSecurityEvent(clientIP(r), "update_failed", who, "")
		writeErr(w, 409, err.Error())
		return
	}
	a.st.AddSecurityEvent(clientIP(r), "update_pending", who, req.Version)
	writeJSON(w, map[string]any{"ok": true, "version": req.Version})
	// systemd launches the immutable entrypoint. Only it can start a trial.
	// Leave time for the HTTPS response to reach a reverse proxy.
	time.AfterFunc(2*time.Second, func() { log.Printf("更新包已校验，准备重启主控至 %s", req.Version); os.Exit(75) })
}
