package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

func (a *API) registerScheduledBackups(m *http.ServeMux) {
	m.HandleFunc("GET /api/backup/schedule", a.auth(a.hScheduledStatus))
	m.HandleFunc("PUT /api/backup/schedule", a.auth(a.hScheduledChange))
	m.HandleFunc("POST /api/backup/schedule/run", a.auth(a.hScheduledRun))
	m.HandleFunc("POST /api/backup/schedule/download", a.auth(a.hScheduledDownload))
}

func (a *API) hScheduledStatus(w http.ResponseWriter, r *http.Request) {
	if vpsScheme(r) == "" {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址管理自动备份")
		return
	}
	a.scheduled.mu.Lock()
	s, err := a.loadBackupState()
	step := a.scheduled.step
	a.scheduled.mu.Unlock()
	if err != nil {
		writeErr(w, 500, errBackupFiles.Error())
		return
	}
	// Deliberate allowlist. Even the Access Key ID and Account ID stay private.
	writeJSON(w, map[string]any{
		"ok": true, "enabled": s.Passphrase != "", "revision": s.Revision,
		"daily": s.Daily, "keep": s.Keep, "next_at": s.NextAt,
		"r2": s.Remote.Bucket != "", "bucket": s.Remote.Bucket, "zone": s.Remote.Zone,
		"history": s.History, "step": step, "running": s.Running, "totp": a.totpEnabled(),
	})
}

type backupApproval struct{ Password, Code string }

type scheduleRequest struct {
	backupApproval
	Revision   string
	Enabled    *bool
	Daily      string
	Keep       int
	Passphrase string
	R2         bool
	backupR2
}

func (a *API) approveBackup(w http.ResponseWriter, r *http.Request, body any, approval *backupApproval, action string) bool {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址在面板中操作")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(body) != nil || d.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "自动备份请求格式错误")
		return false
	}
	_, ok := a.confirmAdmin(w, r, approval.Password, approval.Code, action)
	return ok
}

// Changes require the current revision. Omitted secrets can be reused only
// while the corresponding destination is unchanged. Disabling clears them.
func (s *backupState) change(req scheduleRequest, now time.Time) error {
	if req.Enabled == nil {
		return errors.New("请确认是否启用自动备份")
	}
	if !*req.Enabled {
		s.Passphrase = ""
		s.Remote = backupR2{}
		s.NextAt = 0
	} else {
		next := nextBackupTime(now, req.Daily)
		if next == 0 || req.Keep < 1 || req.Keep > 30 {
			return errors.New("请填写有效的每日时间，保留份数为 1 到 30")
		}
		if req.Passphrase == "" {
			req.Passphrase = s.Passphrase
		}
		if !validBackupPassword(req.Passphrase) || req.Passphrase == req.Password {
			return errors.New("请使用与登录密码不同的独立备份密码，至少 12 个字符，最多 256 位")
		}
		target := backupR2{}
		if req.R2 {
			target = req.backupR2
			if target.Account == "" {
				target.Account = s.Remote.Account
			}
			if target.sameTarget(s.Remote) && target.AccessKey == "" && target.SecretKey == "" {
				target = s.Remote
			}
			if !target.valid() {
				return errors.New("请核对 R2 账户、存储桶和密钥。更换目标时须同时填写两项密钥")
			}
		}
		if s.Passphrase == "" || s.Daily != req.Daily {
			s.NextAt = next
		}
		s.Passphrase = req.Passphrase
		s.Keep = req.Keep
		s.Daily = req.Daily
		if !target.sameTarget(s.Remote) {
			s.forgetRemote()
		}
		s.Remote = target
	}
	if s.Remote.Bucket == "" {
		s.forgetRemote()
	}
	s.Revision = newBackupID()
	return nil
}

func (s *backupState) forgetRemote() {
	for i := range s.History {
		s.History[i].R2 = false
	}
}

// Caller holds scheduled.mu until the state is saved or the job is claimed.
func (a *API) mutableSchedule(w http.ResponseWriter, revision string) (*backupState, bool) {
	s, err := a.loadBackupState()
	switch {
	case err != nil:
		writeErr(w, 500, errBackupFiles.Error())
	case s.Running != nil || a.scheduled.step != "":
		writeErr(w, 409, errBackupBusy.Error())
	case s.Revision != revision:
		writeErr(w, 409, "自动备份设置已变化，请刷新后重试")
	default:
		return &s, true
	}
	return nil, false
}

func (a *API) hScheduledChange(w http.ResponseWriter, r *http.Request) {
	var req scheduleRequest
	if !a.approveBackup(w, r, &req, &req.backupApproval, "backup_schedule") {
		return
	}
	a.scheduled.mu.Lock()
	defer a.scheduled.mu.Unlock()
	s, ok := a.mutableSchedule(w, req.Revision)
	if !ok {
		return
	}
	if err := s.change(req, time.Now()); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if a.saveBackupState(s) != nil {
		writeErr(w, 500, errBackupFiles.Error())
		return
	}
	detail := "已停用"
	if s.Passphrase != "" {
		detail = fmt.Sprintf("每日 %s UTC+8，本机保留 %d 份", s.Daily, s.Keep)
		if s.Remote.Bucket != "" {
			detail += "，已启用 R2"
		}
	}
	a.audit(r, "backup_schedule", detail)
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *API) hScheduledRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		backupApproval
		Revision string
	}
	if !a.approveBackup(w, r, &req, &req.backupApproval, "backup_run") {
		return
	}
	a.scheduled.mu.Lock()
	defer a.scheduled.mu.Unlock()
	s, ok := a.mutableSchedule(w, req.Revision)
	if !ok {
		return
	}
	if s.Passphrase == "" {
		writeErr(w, 409, "请先启用自动备份")
		return
	}
	if err := a.startScheduledBackup(s, time.Now(), true); err != nil {
		if errors.Is(err, errBackupBusy) {
			writeErr(w, 409, err.Error())
		} else {
			writeErr(w, 500, errBackupFiles.Error())
		}
		return
	}
	a.audit(r, "backup_run", "立即运行")
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *API) hScheduledDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		backupApproval
		Name string
	}
	if !a.approveBackup(w, r, &req, &req.backupApproval, "backup_fetch") {
		return
	}
	a.scheduled.mu.Lock()
	s, err := a.loadBackupState()
	a.scheduled.mu.Unlock()
	if err != nil {
		writeErr(w, 500, errBackupFiles.Error())
		return
	}
	for _, entry := range s.History {
		if !entry.Local || req.Name != entry.Name {
			continue
		}
		f, err := entry.openVerified(a.scheduleDir())
		if err != nil {
			writeErr(w, 409, "本机文件不存在或校验失败，请检查其他副本")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", entry.Name))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		a.audit(r, "backup_fetch", "已校验本机加密备份")
		io.CopyN(w, f, entry.Size)
		return
	}
	writeErr(w, 404, "本机未保留这份备份")
}
