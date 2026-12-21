package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AgentPermissions limits management actions at the controller. A true flag
// never overrides a missing Agent capability or a VPS-local restriction.
type AgentPermissions struct {
	Files         bool   `json:"files"`
	Components    bool   `json:"components"`
	Terminal      bool   `json:"terminal"`
	Upgrade       bool   `json:"upgrade"`
	Service       bool   `json:"service"`
	Firewall      bool   `json:"firewall"`
	Revision      string `json:"revision,omitempty"`
	TerminalEpoch string `json:"-"`
}

type agentPolicy struct {
	Permissions   AgentPermissions `json:"permissions"`
	ServerID      int64            `json:"server_id"`
	CreatedAt     int64            `json:"created_at"`
	Nonce         string           `json:"nonce"`
	TerminalEpoch string           `json:"terminal_epoch"`
}

var ErrAgentPermissionsChanged = errors.New("服务器或权限已变化，请重新读取后核对")

const agentPolicyPrefix = "_agent_permissions_v1_"

func agentPolicyKey(id int64) string {
	return agentPolicyPrefix + strconv.FormatInt(id, 10)
}

func defaultAgentPermissions() AgentPermissions {
	return AgentPermissions{Terminal: true, Upgrade: true, Service: true, Firewall: true}
}

// List views never need to read the Agent token, connection details or form
// revisions. Fetch the policy and the last reported mode in one snapshot.
type AgentAccess struct {
	ID                      int64
	Name, Version           string
	MonitorOnly, Unreadable bool
	Permissions             AgentPermissions
}

func (s *Store) ListAgentAccess() ([]AgentAccess, error) {
	rows, err := s.db.Query(`SELECT s.id,s.name,s.created_at,s.agent_version,COALESCE(m.monitor_only,0),p.value
		FROM servers s LEFT JOIN server_meta m ON m.server_id=s.id
		LEFT JOIN settings p ON p.key=? || s.id ORDER BY s.id`, agentPolicyPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentAccess
	for rows.Next() {
		var row AgentAccess
		var raw sql.NullString
		var created int64
		if err := rows.Scan(&row.ID, &row.Name, &created, &row.Version, &row.MonitorOnly, &raw); err != nil {
			return nil, err
		}
		if raw.Valid {
			p, err := storedAgentPolicy(raw.String, row.ID, created)
			row.Unreadable = err != nil
			row.Permissions = p.Permissions
			row.Permissions.Revision = ""
		} else {
			row.Permissions = defaultAgentPermissions()
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func storedAgentPolicy(raw string, id, created int64) (agentPolicy, error) {
	var saved agentPolicy
	if json.Unmarshal([]byte(raw), &saved) != nil || saved.ServerID != id || saved.CreatedAt != created || saved.Nonce == "" {
		return agentPolicy{}, errors.New("Agent 权限记录无效")
	}
	return saved, nil
}

// DisabledAgentUpgrades keeps frequent monitor refreshes to one query.
// The action endpoints always check an individual server again.
func (s *Store) DisabledAgentUpgrades() (map[int64]bool, error) {
	rows, err := s.db.Query(`SELECT s.id,s.created_at,p.value FROM servers s
		JOIN settings p ON p.key=? || s.id`, agentPolicyPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	disabled := make(map[int64]bool)
	for rows.Next() {
		var id, created int64
		var raw string
		if err := rows.Scan(&id, &created, &raw); err != nil {
			return nil, err
		}
		p, err := storedAgentPolicy(raw, id, created)
		if err != nil || !p.Permissions.Upgrade {
			disabled[id] = true
		}
	}
	return disabled, rows.Err()
}

// Keep the per-server policy with its backup. Only an absent row gets
// historical defaults. A broken row must not silently restore permissions.
func readAgentPolicy(q interface{ QueryRow(string, ...any) *sql.Row }, id int64) (agentPolicy, error) {
	var raw sql.NullString
	var created int64
	var name, address string
	err := q.QueryRow(`SELECT s.created_at,s.name,s.address,p.value FROM servers s
		LEFT JOIN settings p ON p.key=? WHERE s.id=?`, agentPolicyKey(id), id).Scan(&created, &name, &address, &raw)
	if err != nil {
		return agentPolicy{}, err
	}
	p := agentPolicy{ServerID: id, CreatedAt: created}
	if raw.Valid {
		p, err = storedAgentPolicy(raw.String, id, created)
		if err != nil {
			return agentPolicy{}, err
		}
	} else {
		p.Permissions = defaultAgentPermissions()
	}
	// Reject stale editing tabs, including changes to the target shown to the operator.
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d/%d/%q/%q/%q", id, created, name, address, raw.String)))
	p.Permissions.Revision = fmt.Sprintf("%x", sum[:16])
	p.Permissions.TerminalEpoch = p.TerminalEpoch
	return p, nil
}

func (s *Store) AgentPermissions(id int64) (AgentPermissions, error) {
	p, err := readAgentPolicy(s.db, id)
	return p.Permissions, err
}

// SetAgentPermissions commits the policy and its audit record together.
func (s *Store) SetAgentPermissions(id int64, want AgentPermissions, ip, user string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	p, err := readAgentPolicy(tx, id)
	if err != nil {
		return err
	}
	old := p.Permissions
	if old.Revision != want.Revision {
		return ErrAgentPermissionsChanged
	}
	var changes []string
	for _, item := range []struct {
		name     string
		from, to bool
	}{
		{"浏览器终端", old.Terminal, want.Terminal},
		{"Agent 升级", old.Upgrade, want.Upgrade},
		{"服务启停", old.Service, want.Service},
		{"防火墙写入", old.Firewall, want.Firewall},
		{"文件管理", old.Files, want.Files},
		{"组件变更", old.Components, want.Components},
	} {
		if item.from == item.to {
			continue
		}
		action := "关闭"
		if item.to {
			action = "开启"
		}
		changes = append(changes, action+item.name)
	}
	if len(changes) == 0 {
		return nil
	}
	p.Nonce = rand.Text()
	// A rapid off/on must still revoke tickets and sessions that predate it.
	if old.Terminal != want.Terminal {
		p.TerminalEpoch = p.Nonce
	}
	want.Revision = ""
	p.Permissions = want
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, agentPolicyKey(id), string(raw)); err != nil {
		return err
	}
	detail := fmt.Sprintf("VPS %d · %s", id, strings.Join(changes, "、"))
	if _, err := tx.Exec(`INSERT INTO security_events(at,ip,kind,username,detail) VALUES(?,?,?,?,?)`, time.Now().Unix(), ip, "agent_permissions_changed", user, detail); err != nil {
		return err
	}
	return tx.Commit()
}
