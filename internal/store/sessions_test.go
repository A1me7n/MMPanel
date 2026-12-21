package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionMigrationActivityAndOwnership(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, err := Open(path)
	mustRestore(t, err)
	pw, err := s.EnsureAdmin("owner")
	mustRestore(t, err)
	now := time.Now().Unix()
	_, err = s.db.Exec(`DROP TABLE sessions;
		CREATE TABLE sessions(token TEXT PRIMARY KEY,admin_id INTEGER NOT NULL,expires_at INTEGER NOT NULL);
		INSERT INTO sessions(token,admin_id,expires_at) VALUES ('old',1,9999999999),('expired',1,1);
		INSERT INTO admins(username,password_hash,created_at) SELECT 'second',password_hash,created_at FROM admins WHERE id=1;`)
	mustRestore(t, err)
	mustRestore(t, s.db.Close())
	s, err = Open(path)
	mustRestore(t, err)
	defer s.db.Close()
	list, err := s.LoginSessions("old")
	mustRestore(t, err)
	if len(list) != 1 || len(list[0].ID) != 32 || list[0].LoginAt != 0 || !list[0].Current {
		t.Fatal("legacy session not migrated")
	}
	if name, ok := s.ActiveAdmin("old"); !ok || name != "owner" {
		t.Fatal("legacy session lost")
	}
	list, err = s.LoginSessions("old")
	mustRestore(t, err)
	if list[0].ActiveAt < now {
		t.Fatal("missing activity")
	}
	if _, ok := s.ActiveAdmin("expired"); ok {
		t.Fatal("revived expired session")
	}
	login, ok := s.VerifyLogin("second", pw)
	if !ok {
		t.Fatal("second administrator unavailable")
	}
	other, err := s.CreateBrowserSession(login, "192.0.2.1", "Firefox")
	mustRestore(t, err)
	if _, err = s.RevokeSessions(other, list[0].ID, "192.0.2.1"); !errors.Is(err, ErrSessionMissing) {
		t.Fatal("cross-account revocation")
	}
	additional, err := s.CreateSession(1)
	mustRestore(t, err)
	_, err = s.db.Exec(`CREATE TRIGGER fail_revoke BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT, 'audit'); END`)
	mustRestore(t, err)
	if _, err = s.RevokeSessions("old", "others", "192.0.2.1"); err == nil {
		t.Fatal("should fail closed on audit failure")
	}
	if _, ok = s.CheckSession(additional); !ok {
		t.Fatal("failed revoke changed session")
	}
	_, err = s.db.Exec("DROP TRIGGER fail_revoke")
	mustRestore(t, err)
	n, err := s.RevokeSessions("old", "others", "192.0.2.1")
	mustRestore(t, err)
	if n != 1 {
		t.Fatal("unexpected affected sessions", n)
	}
	for _, token := range []string{"old", other} {
		if _, ok = s.CheckSession(token); !ok {
			t.Fatal("revoked another user or acting session")
		}
	}
	if _, err = s.RevokeSessions(additional, "others", "192.0.2.1"); !errors.Is(err, ErrSessionMissing) {
		t.Fatal("revoked session allowed to act")
	}
}

func TestLoginAlertWindowAndRestore(t *testing.T) {
	s, path := restoreStore(t)
	var login VerifiedLogin
	mustRestore(t, s.db.QueryRow("SELECT id,password_hash FROM admins WHERE username='owner'").Scan(&login.id, &login.hash))
	add := func(ip string) {
		t.Helper()
		_, err := s.CreateBrowserSession(login, ip, "test browser")
		mustRestore(t, err)
	}
	claim := func(want int) {
		t.Helper()
		b, err := s.ClaimLoginAlerts(time.Now().Unix())
		mustRestore(t, err)
		if len(b) != want {
			t.Fatalf("got %d alerts want %d", len(b), want)
		}
	}
	add("192.0.2.5")
	add("192.0.2.5")
	add("2001:db8::5")
	claim(2)
	claim(0)
	_, err := s.db.Exec("UPDATE security_events SET at=at-31*86400")
	mustRestore(t, err)
	add("192.0.2.5")
	claim(1)
	s.AddSecurityEvent("local", "password_reset_local", "owner", "")
	raw := restoreFixture(t, s, `ALTER TABLE sessions DROP COLUMN public_id;
		ALTER TABLE sessions DROP COLUMN login_at;
		ALTER TABLE sessions DROP COLUMN active_at;
		ALTER TABLE sessions DROP COLUMN login_ip;
		ALTER TABLE sessions DROP COLUMN device;`)
	stageAndConfirm(t, s, path, raw)
	mustRestore(t, s.ApplyPendingRestore(path))
	claim(0)
	s.AddSecurityEvent("local", "password_reset_local", "owner", "")
	claim(1)
	claim(0)
}
