package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetFixture(t *testing.T) (*Store, string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "test # panel")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mmpanel.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB().Close() })
	old, err := s.EnsureAdmin("operator")
	if err != nil {
		t.Fatal(err)
	}
	return s, path, old
}

func TestLocalResetOnline(t *testing.T) {
	s, path, old := resetFixture(t)
	lock, err := LockMaster(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := s.SetSetting("totp_secret", "test-totp"); err != nil {
		t.Fatal(err)
	}
	s.BanIP("192.0.2.3", "test-ban", 300)
	server, err := s.CreateServer("test", "192.0.2.15")
	if err != nil {
		t.Fatal(err)
	}
	pending, ok := s.VerifyLogin("operator", old)
	if !ok {
		t.Fatal("credential setup")
	}
	a, err := s.CreateVerifiedSession(pending)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateVerifiedSession(pending)
	if err != nil {
		t.Fatal(err)
	}
	const next = "test-only-next-local-password"
	buf := []byte(next)
	if err := ResetLocalPassword(path, "", func(name string) ([]byte, error) {
		if name != "operator" {
			t.Fatal("did not detect sole account")
		}
		return buf, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatal("input bytes not cleared")
	}
	if _, ok := s.CheckLogin("operator", old); ok {
		t.Fatal("old password still accepted")
	}
	for _, token := range []string{a, b} {
		if _, ok := s.CheckSession(token); ok {
			t.Fatal("session still active")
		}
	}
	if token, err := s.CreateVerifiedSession(pending); !errors.Is(err, ErrLoginChanged) || token != "" {
		t.Fatal("pre-reset authentication issued a new session")
	}
	now, ok := s.VerifyLogin("operator", next)
	if !ok {
		t.Fatal("new password rejected")
	}
	if _, err := s.CreateVerifiedSession(now); err != nil {
		t.Fatal(err)
	}
	if banned, _ := s.IPBanned("192.0.2.3"); !banned || s.GetSetting("totp_secret") != "test-totp" {
		t.Fatal("MFA or ban changed")
	}
	if after, err := s.GetServer(server.ID); err != nil || after == nil || after.Token != server.Token {
		t.Fatal("server data changed")
	}
	events, err := s.ListSecurityEvents(10)
	if err != nil || len(events) != 1 || events[0].Kind != "password_reset_local" || events[0].Username != "operator" || events[0].IP != "local" {
		t.Fatal("missing local reset audit")
	}
	data, _ := json.Marshal(events)
	for _, v := range []string{old, next, pending.hash, now.hash, a, b} {
		if bytes.Contains(data, []byte(v)) {
			t.Fatal("sensitive audit data")
		}
	}
}

func TestLocalResetIsolation(t *testing.T) {
	s, path, old := resetFixture(t)
	if _, err := s.DB().Exec("INSERT INTO admins(username,password_hash,created_at) SELECT 'another',password_hash,created_at FROM admins WHERE username='operator'"); err != nil {
		t.Fatal(err)
	}
	id, ok := s.CheckLogin("another", old)
	if !ok {
		t.Fatal("second account")
	}
	token, err := s.CreateSession(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "missing"} {
		if err := ResetLocalPassword(path, name, func(string) ([]byte, error) { t.Fatal("unexpected prompt"); return nil, nil }); err == nil {
			t.Fatal("did not require an unambiguous account")
		}
	}
	err = ResetLocalPassword(path, "operator", func(string) ([]byte, error) { return []byte("new-for-operator"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.CheckSession(token); !ok {
		t.Fatal("unrelated session revoked")
	}
	if _, ok := s.CheckLogin("another", old); !ok {
		t.Fatal("unrelated credentials modified")
	}
}

func TestLocalResetRollback(t *testing.T) {
	s, path, old := resetFixture(t)
	login, ok := s.VerifyLogin("operator", old)
	if !ok {
		t.Fatal("auth")
	}
	token, err := s.CreateVerifiedSession(login)
	if err != nil {
		t.Fatal(err)
	}
	reset := func(name string) ([]byte, error) { return []byte("test-only-rollback"), nil }
	if _, err := s.DB().Exec(`CREATE TRIGGER forbid_audit BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT,'test'); END`); err != nil {
		t.Fatal(err)
	}
	if err := ResetLocalPassword(path, "operator", reset); err == nil {
		t.Fatal("expected audit failure")
	}
	if _, err := s.DB().Exec("DROP TRIGGER forbid_audit"); err != nil {
		t.Fatal(err)
	}
	plan, _ := json.Marshal(RestorePlan{ID: strings.Repeat("a", 32), SHA256: strings.Repeat("b", 64), Size: 200, State: "pending"})
	err = ResetLocalPassword(path, "operator", func(name string) ([]byte, error) {
		if err := s.SetSetting(restorePlanKey, string(plan)); err != nil {
			t.Fatal(err)
		}
		return reset(name)
	})
	if err == nil || !strings.Contains(err.Error(), "恢复") {
		t.Fatal("pending restore not checked at commit")
	}
	if _, ok := s.CheckSession(token); !ok {
		t.Fatal("rolled-back logout")
	}
	if _, ok := s.CheckLogin("operator", old); !ok {
		t.Fatal("rolled-back password")
	}
	if events, _ := s.ListSecurityEvents(10); len(events) > 0 {
		t.Fatal("unexpected success event")
	}
}

func TestLocalResetDoesNotOverwriteConcurrentPasswordChange(t *testing.T) {
	s, path, old := resetFixture(t)
	err := ResetLocalPassword(path, "operator", func(name string) ([]byte, error) {
		if err := s.UpdatePassword(1, old, "changed-by-owner"); err != nil {
			t.Fatal(err)
		}
		return []byte("concurrent-reset"), nil
	})
	if err == nil {
		t.Fatal("concurrent password update overwritten")
	}
	if _, ok := s.CheckLogin("operator", "changed-by-owner"); !ok {
		t.Fatal("owner password rejected")
	}
}
