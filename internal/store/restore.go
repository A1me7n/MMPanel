package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	MaxRestoreSize   = 200 << 20
	restorePlanKey   = "_restore_plan_v1"
	restoreResultKey = "_restore_result_v1"
)

var (
	ErrRestoreTooLarge = errors.New("backup exceeds restore size limit")
	ErrRestoreConflict = errors.New("restore plan conflict")
	ErrInvalidBackup   = errors.New("invalid MMPanel backup")
)

type RestorePlan struct {
	ID        string           `json:"id"`
	State     string           `json:"state"`
	SHA256    string           `json:"sha256"`
	Size      int64            `json:"size"`
	CreatedAt int64            `json:"created_at"`
	Counts    map[string]int64 `json:"counts"`
}

type RestoreResult struct {
	State   string `json:"state"`
	At      int64  `json:"at"`
	Backup  string `json:"backup"`
	Message string `json:"message"`
}

type RestoreStatus struct {
	Plan *RestorePlan   `json:"plan"`
	Last *RestoreResult `json:"last"`
}

func (s *Store) RestoreStatus() (RestoreStatus, error) {
	var status RestoreStatus
	rows, err := s.db.Query("SELECT key,value FROM settings WHERE key IN (?,?)", restorePlanKey, restoreResultKey)
	if err != nil {
		return status, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, data string
		if err := rows.Scan(&key, &data); err != nil {
			return status, err
		}
		if key == restorePlanKey {
			if json.Unmarshal([]byte(data), &status.Plan) != nil || !status.Plan.valid() {
				return status, ErrInvalidBackup
			}
		} else {
			if err := json.Unmarshal([]byte(data), &status.Last); err != nil {
				return status, err
			}
		}
	}
	return status, rows.Err()
}

func (p *RestorePlan) valid() bool {
	if p == nil || (p.State != "staged" && p.State != "pending") || p.Size < 100 || p.Size > MaxRestoreSize || len(p.ID) != 32 || len(p.SHA256) != 64 {
		return false
	}
	_, idErr := hex.DecodeString(p.ID)
	_, hashErr := hex.DecodeString(p.SHA256)
	return idErr == nil && hashErr == nil
}

// Never join a client-supplied path. Only a validated server-generated plan ID
// selects a directory. Reject sidecars and links even if someone adds one later.
func (p *RestorePlan) dir(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), ".restore-"+p.ID)
}

func (p *RestorePlan) verify(dbPath string) (string, error) {
	if dbPath == "" || !p.valid() {
		return "", ErrInvalidBackup
	}
	dir := p.dir(dbPath)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", ErrInvalidBackup
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "upload.db" {
		return "", ErrInvalidBackup
	}
	file := filepath.Join(dir, "upload.db")
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() || info.Size() != p.Size {
		return "", ErrInvalidBackup
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(f, MaxRestoreSize+1)); err != nil || hex.EncodeToString(sum.Sum(nil)) != p.SHA256 {
		return "", ErrInvalidBackup
	}
	return file, nil
}

func (p *RestorePlan) cleanup(dbPath string) {
	if dbPath != "" && p.valid() {
		dir := p.dir(dbPath)
		if info, err := os.Lstat(dir); err == nil && info.IsDir() {
			_ = os.Remove(filepath.Join(dir, "upload.db"))
			_ = os.Remove(dir)
		}
	}
}

// Snapshot produces a standalone file including committed WAL data. The copy
// must never carry usable web sessions or schedule another restore on startup.
func (s *Store) Snapshot(ctx context.Context, path string) error {
	return s.snapshot(ctx, path, false)
}

// Downloaded files are portable. A local rollback copy, however, must
// retain the controller's own access policy even after a raw file restore.
func (s *Store) DownloadSnapshot(ctx context.Context, path string) error {
	return s.snapshot(ctx, path, true)
}

func (s *Store) snapshot(ctx context.Context, path string, portable bool) error {
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, `PRAGMA journal_mode=DELETE;
		PRAGMA secure_delete=ON;
		DELETE FROM sessions;
		DELETE FROM settings WHERE key IN ('totp_pending', ?, ?) OR (? AND key=?)`, restorePlanKey, restoreResultKey, portable, allowlistKey)
	if err != nil {
		return err
	}
	var result string
	if err = db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return ErrInvalidBackup
	}
	return db.Close()
}

// Read one extra byte to detect oversize chunked bodies. Content-Length is
// optional and a truncated image must never be accepted as a valid backup.
func copyRestoreUpload(dst io.Writer, src io.Reader) (int64, error) {
	size, err := io.Copy(dst, io.LimitReader(src, MaxRestoreSize+1))
	if size > MaxRestoreSize {
		return size, ErrRestoreTooLarge
	}
	return size, err
}

func (s *Store) StageRestore(ctx context.Context, dbPath string, src io.Reader) error {
	if dbPath == "" {
		return errors.New("missing database path")
	}
	status, err := s.RestoreStatus()
	if err != nil {
		return err
	}
	if status.Plan != nil {
		return ErrRestoreConflict
	}
	p := &RestorePlan{ID: randHex(16), State: "staged", CreatedAt: time.Now().Unix()}
	dir := p.dir(dbPath)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	staged := false
	defer func() {
		if !staged {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, "upload.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	p.Size, err = copyRestoreUpload(io.MultiWriter(f, hash), src)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	p.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if !p.valid() {
		return ErrInvalidBackup
	}

	// Dry run into an empty database created by this version. Include uniqueness,
	// NOT NULL constraints and admin checks, without touching the running store.
	preview, err := Open(filepath.Join(dir, "preview.db"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	p.Counts, err = preview.importBackup(ctx, path, nil)
	if closeErr := preview.db.Close(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBackup, err)
	} else if closeErr != nil {
		return closeErr
	}
	if err = os.Remove(filepath.Join(dir, "preview.db")); err != nil {
		return err
	}
	if _, err := p.verify(dbPath); err != nil {
		return err
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", restorePlanKey, string(encoded))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrRestoreConflict
	}
	staged = true
	return nil
}

func (s *Store) ConfirmRestore(dbPath, id string) error {
	return s.changeRestorePlan(dbPath, id, true)
}

func (s *Store) CancelRestore(dbPath, id string) error {
	return s.changeRestorePlan(dbPath, id, false)
}

func (s *Store) changeRestorePlan(dbPath, id string, confirm bool) error {
	old, err := s.ReadSetting(restorePlanKey)
	if err != nil {
		return err
	}
	var p RestorePlan
	if json.Unmarshal([]byte(old), &p) != nil || !p.valid() || p.ID != id || (confirm && p.State != "staged") {
		return ErrRestoreConflict
	}
	var res sql.Result
	if confirm {
		if _, err = p.verify(dbPath); err != nil {
			return err
		}
		p.State = "pending"
		encoded, encodeErr := json.Marshal(p)
		if encodeErr != nil {
			return encodeErr
		}
		res, err = s.db.Exec("UPDATE settings SET value=? WHERE key=? AND value=?", string(encoded), restorePlanKey, old)
	} else {
		res, err = s.db.Exec("DELETE FROM settings WHERE key=? AND value=?", restorePlanKey, old)
	}
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrRestoreConflict
	}
	if !confirm {
		p.cleanup(dbPath)
	}
	return nil
}

// ApplyPendingRestore runs under the master lock before any HTTP or background
// work starts. The transaction commits both the imported data and consumption
// of the pending plan. An interrupted transaction may safely be retried.
func (s *Store) ApplyPendingRestore(dbPath string) error {
	plan, err := s.ReadSetting(restorePlanKey)
	if err != nil || plan == "" {
		return err
	}
	var p RestorePlan
	result := RestoreResult{At: time.Now().Unix()}
	if json.Unmarshal([]byte(plan), &p) != nil || !p.valid() {
		err = ErrInvalidBackup
	} else if p.State == "staged" {
		return nil
	} else {
		err = s.applyRestore(dbPath, &p, &result)
	}
	if err != nil {
		result.State, result.Message = "failed", "恢复失败，已保留原数据。请检查备份和主控日志"
		payload, _ := json.Marshal(result)
		if _, saveErr := s.db.Exec(`UPDATE OR REPLACE settings SET key=?, value=? WHERE key=? AND value=?`,
			restoreResultKey, string(payload), restorePlanKey, plan); saveErr != nil {
			return errors.Join(err, saveErr)
		}
	}
	p.cleanup(dbPath)
	return err
}

func (s *Store) applyRestore(dbPath string, p *RestorePlan, result *RestoreResult) error {
	source, err := p.verify(dbPath)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(filepath.Dir(dbPath), "before-restore-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := s.Snapshot(ctx, filepath.Join(dir, "mmpanel.db")); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	result.Backup = filepath.ToSlash(filepath.Join(filepath.Base(dir), "mmpanel.db"))
	// Snapshotting a large live database can take a while. Bind the import
	// to the same bytes reviewed by the operator immediately before ATTACH.
	if _, err := p.verify(dbPath); err != nil {
		return err
	}
	result.State, result.Message = "applied", "恢复成功，请妥善保管恢复前备份"
	_, err = s.importBackup(ctx, source, result)
	return err
}
