package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"mmpanel/internal/store"
)

var (
	backupZone      = time.FixedZone("UTC+8", 8*3600)
	validBackupName = regexp.MustCompile(`^mmpanel-[0-9]{8}-[0-9]{6}Z-[0-9a-f]{32}\.mmpbak$`)
	errBackupBusy   = errors.New("正在备份、恢复或更新，请稍后重试")
)

type scheduledBackupRuntime struct {
	mu        sync.Mutex // Serializes schedule changes, dispatch, and publishing results.
	step      string
	alerted   bool
	transport http.RoundTripper
}

func newBackupID() string {
	var buf [16]byte
	rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

func nextBackupTime(now time.Time, daily string) int64 {
	clock, err := time.Parse("15:04", daily)
	if err != nil || clock.Format("15:04") != daily {
		return 0
	}
	at := now.In(backupZone)
	next := time.Date(at.Year(), at.Month(), at.Day(), clock.Hour(), clock.Minute(), 0, 0, backupZone)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next.Unix()
}

func (a *API) scheduledBackupLoop() {
	a.scheduledTick(time.Now())
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		a.scheduledTick(now)
	}
}

func (a *API) backupFailed(reason string) {
	a.st.AddSecurityEvent("", "backup_failed", "", reason)
	go a.notify("⚠️ MMPanel 自动备份异常：" + reason)
}

func (a *API) scheduledTick(now time.Time) {
	rt := &a.scheduled
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.step != "" {
		return
	}
	s, err := a.loadBackupState()
	if err == nil && s.Running != nil {
		// The process exited after claiming a slot. Never assert that the
		// interrupted file was verified. It may not even exist.
		if validBackupName.MatchString(s.Running.Name) {
			os.RemoveAll(filepath.Join(a.scheduleDir(), ".work-"+s.Running.Name))
		}
		s.finish(now, "主控重启中断了自动备份，请核对文件后重新运行")
		if err = a.saveBackupState(&s); err == nil {
			a.backupFailed(s.History[0].Error)
		}
	}
	if err == nil && s.Passphrase != "" && now.Unix() >= s.NextAt {
		err = a.startScheduledBackup(&s, now, false)
		// Retry after an active restore/update.
		if errors.Is(err, errBackupBusy) {
			return
		}
	}
	if err != nil && !rt.alerted {
		a.backupFailed(errBackupFiles.Error())
	}
	rt.alerted = err != nil
}

// Called with scheduled.mu held. Claim the daily slot on disk before
// dispatching, so a restart cannot duplicate a completed scheduled run.
func (a *API) startScheduledBackup(s *backupState, now time.Time, manual bool) error {
	if s.Running != nil || a.scheduled.step != "" || !a.writes.TryRLock() {
		return errBackupBusy
	}
	if a.updating.Load() || !a.backupMu.TryLock() {
		a.writes.RUnlock()
		return errBackupBusy
	}
	if !manual {
		s.NextAt = nextBackupTime(now, s.Daily)
	}
	s.Running = &backupRecord{
		Started: now.Unix(), Manual: manual,
		Name: "mmpanel-" + now.UTC().Format("20060102-150405Z") + "-" + newBackupID() + ".mmpbak",
	}
	if err := a.saveBackupState(s); err != nil {
		a.backupMu.Unlock()
		a.writes.RUnlock()
		return err
	}
	a.scheduled.step = "正在生成并检查数据库快照"
	go a.runScheduledBackup(*s)
	return nil
}

func (a *API) backupStep(step string) {
	a.scheduled.mu.Lock()
	a.scheduled.step = step
	a.scheduled.mu.Unlock()
}

func (a *API) runScheduledBackup(s backupState) {
	defer a.writes.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	reason := a.makeScheduledBackup(ctx, &s)
	s.finish(time.Now(), reason)
	a.scheduled.mu.Lock()
	defer a.scheduled.mu.Unlock()
	defer func() { a.scheduled.step = "" }()
	if a.saveBackupState(&s) != nil {
		reason = "保存自动备份记录失败，请检查数据目录和磁盘空间"
	}
	if reason != "" {
		a.backupFailed(reason)
	} else {
		a.st.AddSecurityEvent("", "backup_success", "", "已回读并校验加密备份")
	}
}

func (s *backupState) finish(now time.Time, reason string) {
	r := s.Running
	r.Finished = now.Unix()
	r.Error = reason
	s.Running = nil
	history := []backupRecord{*r}
	for _, entry := range s.History {
		if len(history) < 30 || entry.Local || entry.R2 {
			history = append(history, entry)
		}
	}
	s.History = history
}

// The restore mutex is only needed while taking the live snapshot. In
// particular, a slow remote upload must not block cancellation of a restore.
func (a *API) takeScheduledSnapshot(ctx context.Context, work, snapshot string) error {
	defer a.backupMu.Unlock()
	if err := os.Mkdir(work, 0700); err != nil {
		return err
	}
	if err := a.st.DownloadSnapshot(ctx, snapshot); err != nil {
		os.RemoveAll(work)
		return err
	}
	return nil
}

func (a *API) makeScheduledBackup(ctx context.Context, s *backupState) string {
	r := s.Running
	dir := a.scheduleDir()
	work := filepath.Join(dir, ".work-"+r.Name)
	snapshot := filepath.Join(work, "snapshot.db")
	if a.takeScheduledSnapshot(ctx, work, snapshot) != nil {
		return "生成快照或检查数据库完整性失败，请检查数据库、目录权限和磁盘空间"
	}
	defer os.RemoveAll(work)
	a.backupStep("正在加密快照")
	sealed := filepath.Join(work, r.Name)
	if err := writeEncryptedSnapshot(sealed, snapshot, s.Passphrase, r); err != nil {
		if errors.Is(err, store.ErrRestoreTooLarge) {
			return "快照超过恢复上限 200 MiB，请先清理数据库"
		}
		return "加密快照失败，请检查磁盘空间"
	}
	if os.Remove(snapshot) != nil {
		return "无法清理临时快照，请检查数据目录"
	}
	a.backupStep("正在回读并校验本机文件")
	if os.Rename(sealed, filepath.Join(dir, r.Name)) != nil {
		return "保存本机文件失败，请检查磁盘空间和权限"
	}
	local, err := r.openVerified(dir)
	if err != nil {
		return "本机文件校验失败，已保留此前的备份"
	}
	defer local.Close()
	r.Local = true
	reason := ""
	if s.Remote.Bucket != "" {
		if !s.Remote.valid() {
			return "R2 配置无效，请重新保存"
		}
		a.backupStep("正在上传 R2 并回读校验")
		client := s.Remote.client(a.scheduled.transport)
		if err = s.Remote.mirror(ctx, client, local, *r); err != nil {
			reason = err.Error()
		} else {
			r.R2 = true
			if !s.prune(true, func(name string) error { return s.Remote.remove(ctx, client, name) }) {
				reason = "R2 备份已校验，清理旧文件失败，请检查删除权限"
			}
		}
	}
	a.backupStep("正在清理过期备份")
	if !s.prune(false, func(name string) error { return os.Remove(filepath.Join(dir, name)) }) {
		if reason != "" {
			reason += "。"
		}
		reason += "清理旧的本机备份失败，请检查目录权限"
	}
	return reason
}

// Count verified copies separately for each destination. Never list a bucket
// or delete files outside this controller's authenticated manifest.
func (s *backupState) prune(remote bool, remove func(string) error) bool {
	retained := 1 // The newly verified file.
	ok := true
	for i := range s.History {
		saved := &s.History[i].Local
		if remote {
			saved = &s.History[i].R2
		}
		if !*saved {
			continue
		}
		retained++
		if retained <= s.Keep {
			continue
		}
		name := s.History[i].Name
		if !validBackupName.MatchString(name) {
			ok = false
			continue
		}
		if err := remove(name); err != nil && !os.IsNotExist(err) {
			ok = false
			continue
		}
		*saved = false
	}
	return ok
}
