package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func mustRestore(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func restoreStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "主控 #1", "mmpanel.db")
	mustRestore(t, os.MkdirAll(filepath.Dir(path), 0700))
	s, err := Open(path)
	mustRestore(t, err)
	t.Cleanup(func() { s.db.Close() })
	_, err = s.EnsureAdmin("owner")
	mustRestore(t, err)
	mustRestore(t, s.SetSetting("example", "current"))
	return s, path
}

func restoreFixture(t *testing.T, s *Store, mutation string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "snapshot.db")
	mustRestore(t, s.DownloadSnapshot(t.Context(), p))
	testDB, err := sql.Open("sqlite", p)
	mustRestore(t, err)
	_, err = testDB.Exec(`UPDATE settings SET value='restored' WHERE key='example';
		INSERT INTO servers(name,token,created_at) VALUES ('edge','agent-secret', 42);
		INSERT INTO sessions(token,admin_id,expires_at) VALUES ('old-session',1,9999999999);
		INSERT INTO settings(key,value) VALUES ('_restore_plan_v1','untrusted'),('totp_pending','stale');` + mutation)
	mustRestore(t, err)
	mustRestore(t, testDB.Close())
	b, err := os.ReadFile(p)
	mustRestore(t, err)
	return b
}

func readRestoreStatus(t *testing.T, s *Store) RestoreStatus {
	t.Helper()
	status, err := s.RestoreStatus()
	mustRestore(t, err)
	return status
}

func stageAndConfirm(t *testing.T, s *Store, path string, b []byte) *RestorePlan {
	t.Helper()
	mustRestore(t, s.StageRestore(t.Context(), path, bytes.NewReader(b)))
	p := readRestoreStatus(t, s).Plan
	if p == nil || p.State != "staged" || p.Counts["servers"] != 1 {
		t.Fatalf("bad preview: %+v", p)
	}
	mustRestore(t, s.ConfirmRestore(path, p.ID))
	return p
}

const priorWorkspaceSchema = `
ALTER TABLE subscriptions DROP COLUMN paused;
ALTER TABLE subscriptions DROP COLUMN alerts;
ALTER TABLE subscriptions DROP COLUMN strategy;
DROP TABLE sub_devices;
DROP TABLE sub_deliveries;
DROP TABLE line_samples;
DROP TABLE deployment_tasks;
DROP TABLE deployment_versions;
`

func TestWorkspaceUpgradeAndRestore(t *testing.T) {
	s, path := restoreStore(t)
	sub, err := s.CreateSub("legacy", []int64{})
	mustRestore(t, err)
	_, err = s.db.Exec(priorWorkspaceSchema)
	mustRestore(t, err)
	mustRestore(t, s.db.Close())
	st, err := Open(path)
	mustRestore(t, err)
	defer st.db.Close()
	migrated, err := st.SubByToken(sub.Token)
	mustRestore(t, err)
	if migrated == nil || migrated.ID != sub.ID || migrated.Paused || migrated.Alerts || migrated.Strategy != "" {
		t.Fatal("legacy subscription changed during upgrade")
	}
	dev := newDeliveryDevice(t, st, sub.ID, "tablet")
	token, err := st.SubDeviceToken(sub.ID, dev.ID)
	mustRestore(t, err)
	_, err = st.NoteDelivery(sub.ID, Delivery{DeviceID: dev.ID, At: 1234, Network: "192.0.2.0/24", Client: "test"})
	mustRestore(t, err)
	mustRestore(t, st.UpdateSubAccess(sub.ID, true, true, "fallback", SecurityEvent{}))
	mustRestore(t, st.SetSetting(LineScheduleKey, `{"minutes":30,"targets":{"n1":"example"}}`))
	backup := restoreFixture(t, st, "")
	mustRestore(t, st.RevokeSubDevice(sub.ID, dev.ID, SecurityEvent{}))
	stageAndConfirm(t, st, path, backup)
	mustRestore(t, st.ApplyPendingRestore(path))
	d, err := st.DeviceByToken(token)
	mustRestore(t, err)
	rows, err := st.Deliveries(sub.ID)
	mustRestore(t, err)
	restored, err := st.SubByToken(sub.Token)
	mustRestore(t, err)
	if d == nil || d.ID != dev.ID || len(rows) != 1 || rows[0].DeviceID != dev.ID || restored == nil || !restored.Paused || !restored.Alerts || restored.Strategy != "fallback" || st.GetSetting(LineScheduleKey) != "" {
		t.Fatal("device or subscription restore mismatch, or test schedule resumed")
	}
}

func TestRestoreRoundTrip(t *testing.T) {
	s, path := restoreStore(t)
	currentSession, err := s.CreateSession(1)
	mustRestore(t, err)
	b := restoreFixture(t, s, priorWorkspaceSchema+`ALTER TABLE subscriptions DROP COLUMN template_id;
		ALTER TABLE subscriptions DROP COLUMN import_ids;
		ALTER TABLE subscriptions DROP COLUMN source_ids;
		DROP TABLE subscription_sources;
		DROP TABLE watches;
		DROP TABLE watch_hours;
		DROP TABLE watch_incidents;
		DROP TABLE fleet_settings;
		DROP TABLE fleet_daily;
		ALTER TABLE subscriptions DROP COLUMN imports_only;
		DROP TABLE imported_nodes;
		DROP TABLE deployment_history;
		UPDATE sqlite_sequence SET seq=75 WHERE name='servers';`)
	p := stageAndConfirm(t, s, path, b)
	if s.GetSetting("example") != "current" || readRestoreStatus(t, s).Plan.State != "pending" {
		t.Fatal("confirmation mutated live data")
	}
	mustRestore(t, s.SetSetting("latest", "after-confirmation"))
	mustRestore(t, s.db.Close())
	reopened, err := Open(path)
	mustRestore(t, err)
	defer reopened.db.Close()
	mustRestore(t, reopened.ApplyPendingRestore(path))
	status := readRestoreStatus(t, reopened)
	if status.Plan != nil || status.Last == nil || status.Last.State != "applied" || status.Last.Backup == "" {
		t.Fatalf("unexpected restore status: %+v", status)
	}
	if reopened.GetSetting("example") != "restored" || reopened.GetSetting("latest") != "" || reopened.GetSetting("totp_pending") != "" {
		t.Fatal("restore data mismatch")
	}
	res, err := reopened.db.Exec("INSERT INTO servers(name,token,created_at) VALUES('second','new-token',123)")
	mustRestore(t, err)
	if id, err := res.LastInsertId(); err != nil || id != 76 {
		t.Fatal("lost AUTOINCREMENT high-water mark")
	}
	if _, err := os.Stat(p.dir(path)); !os.IsNotExist(err) {
		t.Fatal("upload not removed")
	}
	for _, token := range []string{currentSession, "old-session"} {
		if _, valid := reopened.CheckSession(token); valid {
			t.Fatal("session survived restore")
		}
	}
	rollback, err := Open(filepath.Join(filepath.Dir(path), status.Last.Backup))
	mustRestore(t, err)
	defer rollback.db.Close()
	if rollback.GetSetting("example") != "current" || rollback.GetSetting("latest") != "after-confirmation" || readRestoreStatus(t, rollback).Plan != nil {
		t.Fatal("stale rollback backup or retained restore plan")
	}
	if _, valid := rollback.CheckSession(currentSession); valid {
		t.Fatal("rollback leaked login session")
	}
	mustRestore(t, reopened.SetSetting("example", "new"))
	mustRestore(t, reopened.ApplyPendingRestore(path))
	if reopened.GetSetting("example") != "new" {
		t.Fatal("restore replayed")
	}
}

func TestRestoreRejectsInvalidData(t *testing.T) {
	s, path := restoreStore(t)
	for _, mutation := range []string{
		"DROP TABLE admins",
		"DROP TABLE servers",
		"ALTER TABLE servers DROP COLUMN name",
		"UPDATE admins SET password_hash='invalid'",
		"INSERT INTO settings(key,value) VALUES('totp_secret','!')",
		"CREATE TRIGGER unexpected AFTER DELETE ON sessions BEGIN SELECT 1; END",
		"CREATE VIEW fake AS SELECT * FROM admins",
		"CREATE TABLE foreign_data(id INTEGER)",
	} {
		t.Run(mutation, func(t *testing.T) {
			if err := s.StageRestore(t.Context(), path, bytes.NewReader(restoreFixture(t, s, mutation))); !errors.Is(err, ErrInvalidBackup) {
				t.Fatalf("expected rejection: %v", err)
			}
		})
	}
	b := restoreFixture(t, s, "")
	if err := s.StageRestore(t.Context(), path, bytes.NewReader(append(bytes.Clone(b), 0))); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("trailing bytes: %v", err)
	}
	clear(b[100:512])
	if err := s.StageRestore(t.Context(), path, bytes.NewReader(b)); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("corrupt image: %v", err)
	}
	if readRestoreStatus(t, s).Plan != nil || s.GetSetting("example") != "current" {
		t.Fatal("invalid input mutated live state")
	}
}

type zeroUpload struct{}

func (zeroUpload) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestRestoreChunkedSizeLimit(t *testing.T) {
	if n, err := copyRestoreUpload(io.Discard, io.LimitReader(zeroUpload{}, MaxRestoreSize)); n != MaxRestoreSize || err != nil {
		t.Fatalf("exact limit: %d %v", n, err)
	}
	if n, err := copyRestoreUpload(io.Discard, zeroUpload{}); n != MaxRestoreSize+1 || !errors.Is(err, ErrRestoreTooLarge) {
		t.Fatalf("unbounded stream: %d %v", n, err)
	}
}

func TestRestoreTamperingBeforeConfirmation(t *testing.T) {
	s, path := restoreStore(t)
	b := restoreFixture(t, s, "")
	mustRestore(t, s.StageRestore(t.Context(), path, bytes.NewReader(b)))
	p := readRestoreStatus(t, s).Plan
	b[100]++
	mustRestore(t, os.WriteFile(filepath.Join(p.dir(path), "upload.db"), b, 0600))
	if err := s.ConfirmRestore(path, p.ID); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("confirmed changed file: %v", err)
	}
	mustRestore(t, s.CancelRestore(path, p.ID))
	if _, err := os.Stat(p.dir(path)); !os.IsNotExist(err) {
		t.Fatal("cancel left corrupt upload")
	}
}

func TestRestoreFailureKeepsOriginal(t *testing.T) {
	s, path := restoreStore(t)
	b := restoreFixture(t, s, "")
	for _, kind := range []string{"wal", "shm", "journal", "tamper", "late-constraint"} {
		t.Run(kind, func(t *testing.T) {
			p := stageAndConfirm(t, s, path, b)
			upload := filepath.Join(p.dir(path), "upload.db")
			switch kind {
			case "tamper":
				bad := bytes.Clone(b)
				bad[0]++
				mustRestore(t, os.WriteFile(upload, bad, 0600))
			case "late-constraint":
				_, err := s.db.Exec(`CREATE TRIGGER refuse BEFORE INSERT ON servers BEGIN SELECT RAISE(ABORT,'test'); END`)
				mustRestore(t, err)
			default:
				mustRestore(t, os.WriteFile(upload+"-"+kind, []byte("not SQLite"), 0600))
			}
			if err := s.ApplyPendingRestore(path); err == nil {
				t.Fatal("expected failure")
			}
			status := readRestoreStatus(t, s)
			if status.Plan != nil || status.Last == nil || status.Last.State != "failed" || s.GetSetting("example") != "current" {
				t.Fatalf("failed restore mutated data or left plan: %+v", status)
			}
			if kind == "late-constraint" && status.Last.Backup == "" {
				t.Fatal("missing rollback backup")
			}
			mustRestore(t, s.ApplyPendingRestore(path))
		})
	}
}

func TestRestoreRejectsUnsafePlan(t *testing.T) {
	s, path := restoreStore(t)
	data, err := json.Marshal(RestorePlan{State: "pending", ID: "../../../../../../../../../../..", SHA256: string(bytes.Repeat([]byte("0"), 64)), Size: 512})
	mustRestore(t, err)
	mustRestore(t, s.SetSetting(restorePlanKey, string(data)))
	if err := s.ApplyPendingRestore(path); !errors.Is(err, ErrInvalidBackup) {
		t.Fatal(err)
	}
	if readRestoreStatus(t, s).Plan != nil || s.GetSetting("example") != "current" {
		t.Fatal("unsafe restore plan not removed")
	}
}

func TestMasterLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	lock, err := LockMaster(path)
	mustRestore(t, err)
	if second, err := LockMaster(path); err == nil {
		second.Close()
		t.Fatal("second master acquired the same lock")
	}
	mustRestore(t, lock.Close())
	next, err := LockMaster(path)
	mustRestore(t, err)
	mustRestore(t, next.Close())
}

func TestRestoreCanceledContext(t *testing.T) {
	s, path := restoreStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.StageRestore(ctx, path, bytes.NewReader(restoreFixture(t, s, ""))); err == nil {
		t.Fatal("accepted canceled upload")
	}
	if readRestoreStatus(t, s).Plan != nil {
		t.Fatal("unexpected pending plan")
	}
}
