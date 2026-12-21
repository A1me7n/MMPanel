package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentPermissionsScopeAndRevision(t *testing.T) {
	s, _ := restoreStore(t)
	a, err := s.CreateServer("A", "one.example.test")
	mustRestore(t, err)
	b, err := s.CreateServer("B", "two.example.test")
	mustRestore(t, err)
	before, err := s.AgentPermissions(a.ID)
	mustRestore(t, err)
	if !before.Terminal || !before.Service || !before.Firewall || !before.Upgrade || before.Revision == "" {
		t.Fatalf("unexpected default permissions: %+v", before)
	}
	want := before
	want.Upgrade = false
	if !errors.Is(s.SetAgentPermissions(b.ID, want, "", ""), ErrAgentPermissionsChanged) {
		t.Fatal("accepted a revision for another VPS")
	}
	mustRestore(t, s.SetAgentPermissions(a.ID, want, "127.0.0.1", "admin"))
	if !errors.Is(s.SetAgentPermissions(a.ID, before, "", ""), ErrAgentPermissionsChanged) {
		t.Fatal("accepted a stale revision")
	}
	_, err = s.RotateToken(a.ID)
	mustRestore(t, err)
	got, err := s.AgentPermissions(a.ID)
	mustRestore(t, err)
	if got.Upgrade || !got.Service || !got.Firewall || !got.Terminal || got.TerminalEpoch != before.TerminalEpoch {
		t.Fatalf("changed unrelated permissions: %+v", got)
	}
	disabled, err := s.DisabledAgentUpgrades()
	mustRestore(t, err)
	if len(disabled) != 1 || !disabled[a.ID] {
		t.Fatalf("disabled upgrades: %v", disabled)
	}
	events, err := s.ListSecurityEvents(10)
	mustRestore(t, err)
	if len(events) != 1 || events[0].Kind != "agent_permissions_changed" || !strings.Contains(events[0].Detail, "关闭Agent 升级") {
		t.Fatalf("bad audit: %+v", events)
	}
	mustRestore(t, s.UpdateServer(a.ID, "A", "new.example.test"))
	got.Terminal = false
	if !errors.Is(s.SetAgentPermissions(a.ID, got, "", ""), ErrAgentPermissionsChanged) {
		t.Fatal("accepted confirmation for old address")
	}
	mustRestore(t, s.SetSetting(agentPolicyKey(b.ID), s.GetSetting(agentPolicyKey(a.ID))))
	if _, err := s.AgentPermissions(b.ID); err == nil {
		t.Fatal("reused another VPS policy")
	}
	mustRestore(t, s.SetSetting(agentPolicyKey(b.ID), "{}"))
	if _, err := s.AgentPermissions(b.ID); err == nil {
		t.Fatal("broken permissions became defaults")
	}
	disabled, err = s.DisabledAgentUpgrades()
	mustRestore(t, err)
	if !disabled[b.ID] {
		t.Fatal("broken permissions exposed upgrade")
	}
	view, err := s.ListAgentAccess()
	mustRestore(t, err)
	if len(view) != 2 || view[0].Permissions.Upgrade || !view[0].Permissions.Firewall || view[0].Permissions.Revision != "" || !view[1].Unreadable || view[1].Permissions.Terminal {
		t.Fatal("policy list did not match individual permissions")
	}
	mustRestore(t, s.DeleteServer(b.ID))
	if s.GetSetting(agentPolicyKey(b.ID)) != "" {
		t.Fatal("orphan permission setting")
	}
	if _, err := s.AgentPermissions(b.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted server returned defaults")
	}
}

func TestAgentPermissionsRestoreAndAudit(t *testing.T) {
	s, path := restoreStore(t)
	server, err := s.CreateServer("edge", "one.example.test")
	mustRestore(t, err)
	p, err := s.AgentPermissions(server.ID)
	mustRestore(t, err)
	p.Terminal = false
	mustRestore(t, s.SetAgentPermissions(server.ID, p, "", "admin"))
	saved, err := s.AgentPermissions(server.ID)
	mustRestore(t, err)
	file := filepath.Join(t.TempDir(), "snapshot.db")
	mustRestore(t, s.Snapshot(t.Context(), file))
	data, err := os.ReadFile(file)
	mustRestore(t, err)
	want := saved
	want.Terminal = true
	mustRestore(t, s.SetAgentPermissions(server.ID, want, "", "admin"))
	now, err := s.AgentPermissions(server.ID)
	mustRestore(t, err)
	if !now.Terminal || now.TerminalEpoch == saved.TerminalEpoch || saved.TerminalEpoch == "" {
		t.Fatal("terminal authorization was reused after off/on")
	}
	stageAndConfirm(t, s, path, data)
	mustRestore(t, s.ApplyPendingRestore(path))
	got, err := s.AgentPermissions(server.ID)
	mustRestore(t, err)
	if got != saved {
		t.Fatalf("restore changed policy: %+v", got)
	}
	_, err = s.db.Exec(`CREATE TRIGGER deny_audit BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT,'test'); END`)
	mustRestore(t, err)
	if s.SetAgentPermissions(server.ID, want, "", "admin") == nil {
		t.Fatal("saved permissions without an audit event")
	}
	got, err = s.AgentPermissions(server.ID)
	mustRestore(t, err)
	if got != saved {
		t.Fatal("failed audit did not roll back permission update")
	}
}
