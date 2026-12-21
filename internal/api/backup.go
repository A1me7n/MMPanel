package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mmpanel/internal/store"
)

func (a *API) hBackup(w http.ResponseWriter, r *http.Request) {
	dir, err := os.MkdirTemp("", "mmpanel-backup-")
	if err != nil {
		writeErr(w, 500, "无法创建备份临时目录")
		return
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "snapshot.db")
	if err := a.st.DownloadSnapshot(r.Context(), path); err != nil {
		log.Printf("备份失败: %v", err)
		writeErr(w, 500, "备份失败，请检查磁盘空间和主控日志")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 500, "无法打开备份文件")
		return
	}
	defer f.Close()
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"mmpanel-%s.db\"", time.Now().Format("20060102-150405")))
	if r.Method == http.MethodGet {
		a.audit(r, "backup_download", "")
	}
	http.ServeContent(w, r, "snapshot.db", time.Time{}, f)
}

func (a *API) restoreResponse(w http.ResponseWriter, err error) {
	if err == nil {
		var status store.RestoreStatus
		if status, err = a.st.RestoreStatus(); err == nil {
			writeJSON(w, map[string]any{"ok": true, "plan": status.Plan, "last": status.Last})
			return
		}
	}
	switch {
	case errors.Is(err, store.ErrRestoreTooLarge):
		writeErr(w, 413, "备份大小超过 200 MiB")
	case errors.Is(err, store.ErrRestoreConflict):
		writeErr(w, 409, "恢复计划已变更。请刷新并确认当前计划，上传新文件前请先取消现有计划")
	case errors.Is(err, store.ErrInvalidBackup):
		writeErr(w, 400, "备份损坏、内容已变化或不兼容。请选择完整的 MMPanel 数据库备份")
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 408, "校验备份超时")
	default:
		log.Printf("恢复计划处理失败: %v", err)
		writeErr(w, 500, "无法处理恢复计划，请检查磁盘空间和主控日志")
	}
}

func (a *API) hRestoreStatus(w http.ResponseWriter, _ *http.Request) {
	a.restoreResponse(w, nil)
}

// 上传只创建预检计划。即使用户确认也要等主控重新启动后才会恢复。
func (a *API) hRestore(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > store.MaxRestoreSize {
		a.restoreResponse(w, store.ErrRestoreTooLarge)
		return
	}
	if !a.backupMu.TryLock() {
		a.restoreResponse(w, store.ErrRestoreConflict)
		return
	}
	defer a.backupMu.Unlock()
	a.restoreResponse(w, a.st.StageRestore(r.Context(), a.dbPath, r.Body))
}

type restoreRequest struct{ ID, Password, Code string }

func readRestoreRequest(w http.ResponseWriter, r *http.Request) (restoreRequest, bool) {
	var req restoreRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || req.ID == "" {
		writeErr(w, 400, "恢复请求格式错误")
		return req, false
	}
	return req, true
}

func (a *API) hRestoreCancel(w http.ResponseWriter, r *http.Request) {
	req, ok := readRestoreRequest(w, r)
	if !ok {
		return
	}
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	a.restoreResponse(w, a.st.CancelRestore(a.dbPath, req.ID))
}

func (a *API) hRestoreConfirm(w http.ResponseWriter, r *http.Request) {
	req, ok := readRestoreRequest(w, r)
	if !ok {
		return
	}
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	username, ok := a.confirmAdmin(w, r, req.Password, req.Code, "restore")
	if !ok {
		return
	}
	err := a.st.ConfirmRestore(a.dbPath, req.ID)
	if err == nil {
		a.st.AddSecurityEvent(clientIP(r), "restore_pending", username, "")
	}
	a.restoreResponse(w, err)
}

// confirmAdmin binds a sensitive action to the current session and applies
// the same failure throttling and second factor as account verification.
func (a *API) confirmAdmin(w http.ResponseWriter, r *http.Request, password, code, action string) (string, bool) {
	ip := clientIP(r)
	if banned, _ := a.st.IPBanned(ip); banned {
		writeErr(w, 403, "验证尝试过多，请稍后重试")
		return "", false
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie("mmp_s"); err == nil && c.Value != "" {
		token = c.Value
	}
	id, valid := a.st.CheckSession(token)
	var username string
	if !valid || a.st.DB().QueryRow("SELECT username FROM admins WHERE id=?", id).Scan(&username) != nil {
		writeErr(w, 401, "请重新登录")
		return "", false
	}
	if admin, valid := a.st.CheckLogin(username, password); !valid || admin != id {
		a.recordLoginFailure(ip, username, action+"_password")
		writeErr(w, 403, "当前管理员密码错误")
		return "", false
	}
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	secret, err := a.st.ReadSetting("totp_secret")
	if err != nil {
		writeErr(w, 500, "无法读取两步验证设置")
		return "", false
	}
	if secret != "" && !totpVerify(secret, code) {
		a.recordLoginFailure(ip, username, action+"_totp")
		writeErr(w, 403, "请输入正确的两步验证码")
		return "", false
	}
	return username, true
}
