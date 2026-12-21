package store

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAllowlistNormalize(t *testing.T) {
	list, err := newAllowlist(true, []string{" 192.0.2.4 ", "::ffff:192.0.2.4/128", "192.0.2.4/32", "2001:db8:0:1::/64", "::ffff:203.0.113.0/120", "::1"})
	if err != nil || !slices.Equal(list.Entries, []string{"192.0.2.4", "2001:db8:0:1::/64", "203.0.113.0/24", "::1"}) {
		t.Fatal("unexpected canonical addresses", list, err)
	}
	for ip, want := range map[string]bool{
		"192.0.2.4": true, "::ffff:192.0.2.4": true, "192.0.2.9": false,
		"203.0.113.20": true, "203.0.114.0": false, "::1": true, "127.0.0.1": false,
		"2001:db8:0:1::23": true, "2001:db8::1": false,
	} {
		if list.Allows(netip.MustParseAddr(ip)) != want {
			t.Fatalf("bad decision for %s", ip)
		}
	}
	for _, bad := range []string{"", "localhost", "not an IP", "0.0.0.0", "::", "::/0", "0.0.0.0/0", "::ffff:0.0.0.0/96", "192.0.2.1/24", "192.0.2.1:80", "fe80::ab%eth0", "224.0.0.0/8", "2001:db8::1/64"} {
		if _, err := newAllowlist(true, []string{bad}); !errors.Is(err, ErrAllowlistInvalid) {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, entries := range [][]string{nil, make([]string, maxAllowlistEntries+1)} {
		if _, err := newAllowlist(true, entries); !errors.Is(err, ErrAllowlistInvalid) {
			t.Fatal("accepted empty or too long list")
		}
	}
}

func TestAllowlistLocalRecovery(t *testing.T) {
	s, path := restoreStore(t)
	if err := s.SetSetting("totp_secret", "unchanged"); err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(1)
	mustRestore(t, err)
	ip := netip.MustParseAddr("192.0.2.100")
	first, err := s.ReadAllowlist()
	mustRestore(t, err)
	if first.Enabled {
		t.Fatal("default denied")
	}
	save := func(rev string) error { return s.SaveAllowlist(true, []string{ip.String()}, rev, "owner", session, ip) }
	if err := s.SaveAllowlist(true, []string{"192.0.2.9"}, first.Revision, "owner", session, ip); !errors.Is(err, ErrAllowlistInvalid) {
		t.Fatal("lockout permitted")
	}
	mustRestore(t, save(first.Revision))
	if !errors.Is(save(first.Revision), ErrAllowlistChanged) {
		t.Fatal("stale form permitted")
	}
	applied, err := s.ReadAllowlist()
	mustRestore(t, err)
	if !applied.Enabled || !applied.Allows(ip) {
		t.Fatal("policy not enabled")
	}
	if changed, err := DisableLocalAllowlist(path); err != nil || !changed {
		t.Fatal("local recovery failed", err)
	}
	if changed, err := DisableLocalAllowlist(path); err != nil || changed {
		t.Fatal("recovery should be idempotent")
	}
	if !errors.Is(save(applied.Revision), ErrAllowlistChanged) {
		t.Fatal("stale form re-enabled allowlist")
	}
	status, err := s.ReadAllowlist()
	mustRestore(t, err)
	if status.Enabled || len(status.Entries) != 0 || s.GetSetting("totp_secret") != "unchanged" {
		t.Fatal("recovery changed unrelated settings")
	}
	if _, ok := s.CheckSession(session); !ok {
		t.Fatal("recovery changed admin session")
	}
	s.DeleteSession(session)
	if !errors.Is(save(status.Revision), ErrAllowlistChanged) {
		t.Fatal("stale session allowed to save")
	}
	mustRestore(t, s.SetSetting(allowlistKey, "bad policy"))
	if _, err := s.ReadAllowlist(); err == nil {
		t.Fatal("ignored malformed policy")
	}
	if changed, err := DisableLocalAllowlist(path); err != nil || !changed {
		t.Fatal("corrupt policy recovery failed", err)
	}
	events, err := s.ListSecurityEvents(10)
	if err != nil || len(events) != 3 || events[0].Kind != "allowlist_disabled_local" || events[2].Kind != "allowlist_enabled" {
		t.Fatal("unexpected audit", err)
	}
	missing := filepath.Join(t.TempDir(), "mmpanel.db")
	if _, err := DisableLocalAllowlist(missing); err == nil {
		t.Fatal("allowed missing database")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("missing database created")
	}
}

func TestAllowlistAuditRollsBack(t *testing.T) {
	s, _ := restoreStore(t)
	token, err := s.CreateSession(1)
	mustRestore(t, err)
	_, err = s.db.Exec(`CREATE TRIGGER fail_policy_record BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT,'test'); END`)
	mustRestore(t, err)
	ip := netip.MustParseAddr("192.0.2.1")
	list, err := s.ReadAllowlist()
	mustRestore(t, err)
	if err := s.SaveAllowlist(true, []string{ip.String()}, list.Revision, "owner", token, ip); err == nil {
		t.Fatal("audit failure ignored")
	}
	if enabled, err := s.AllowlistEnabled(); err != nil || enabled {
		t.Fatal("failed write had side effects")
	}
}

func TestAllowlistRestoreKeepsControllerPolicy(t *testing.T) {
	s, path := restoreStore(t)
	session, err := s.CreateSession(1)
	mustRestore(t, err)
	ip := netip.MustParseAddr("192.0.2.4")
	initial, err := s.ReadAllowlist()
	mustRestore(t, err)
	mustRestore(t, s.SaveAllowlist(true, []string{ip.String()}, initial.Revision, "owner", session, ip))
	saved, err := s.ReadAllowlist()
	mustRestore(t, err)
	local := filepath.Join(t.TempDir(), "rollback.db")
	mustRestore(t, s.Snapshot(t.Context(), local))
	copy, err := Open(local)
	mustRestore(t, err)
	rollback, err := copy.ReadAllowlist()
	mustRestore(t, err)
	mustRestore(t, copy.db.Close())
	if !rollback.Enabled || rollback.Revision != saved.Revision {
		t.Fatal("local rollback lost policy")
	}
	// Insertion below would fail if the local policy were copied into exports.
	snapshot := restoreFixture(t, s, `INSERT INTO settings(key,value) VALUES('_admin_allowlist_v1','untrusted');`)
	stageAndConfirm(t, s, path, snapshot)
	mustRestore(t, s.ApplyPendingRestore(path))
	after, err := s.ReadAllowlist()
	if err != nil || !after.Enabled || !after.Allows(ip) || after.Revision != saved.Revision || s.GetSetting("example") != "restored" {
		t.Fatal("lost local policy or failed to restore other settings", err)
	}
}
