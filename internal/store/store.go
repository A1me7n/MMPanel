package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

type Store struct {
	db      *sql.DB
	samples sampleCache
}

type Server struct {
	UpgradeDisabled bool   `json:"upgrade_disabled,omitempty"`
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Address         string `json:"address"`
	Token           string `json:"token"`
	Status          string `json:"status"` // online / offline
	AgentVer        string `json:"agent_version"`
	XrayRunning     bool   `json:"xray_running"`
	LastSeen        int64  `json:"last_seen"`
	CreatedAt       int64  `json:"created_at"`
}

type Inbound struct {
	ID        int64  `json:"id"`
	ServerID  int64  `json:"server_id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"` // vless / vmess / trojan / shadowsocks
	Port      int    `json:"port"`
	Transport string `json:"transport"` // tcp / ws
	Security  string `json:"security"`  // none / tls / reality
	Params    string `json:"params"`    // JSON blob
	Core      string `json:"core"`      // xray / sing-box
	Enabled   bool   `json:"enabled"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
	CreatedAt int64  `json:"created_at"`
}

type Subscription struct {
	Device       *SubDevice `json:"-"`
	Paused       bool       `json:"paused"`
	Strategy     string     `json:"strategy"`
	Alerts       bool       `json:"alerts"`
	DeployedOnly bool       `json:"deployed_only"`
	TemplateID   int64      `json:"template_id"`
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	Token        string     `json:"token,omitempty"`
	InboundIDs   string     `json:"inbound_ids"` // JSON []
	ImportIDs    string     `json:"import_ids"`  // Always opt in to individual external links.
	SourceIDs    string     `json:"source_ids"`
	ImportsOnly  bool       `json:"imports_only"`
	TrafficLimit int64      `json:"traffic_limit"`
	ExpireAt     int64      `json:"expire_at"`
	CreatedAt    int64      `json:"created_at"`
	Used         int64      `json:"used"`
}

const schema = `
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL,
  public_id TEXT NOT NULL DEFAULT '',
  login_at INTEGER NOT NULL DEFAULT 0,
  active_at INTEGER NOT NULL DEFAULT 0,
  login_ip TEXT NOT NULL DEFAULT '',
  device TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '',
  token TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL DEFAULT 'offline',
  agent_version TEXT NOT NULL DEFAULT '',
  xray_running INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS server_meta (
  node_domain TEXT NOT NULL DEFAULT '',
  server_id INTEGER PRIMARY KEY,
  monitor_only INTEGER NOT NULL DEFAULT 0,
  group_name TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS monitor_samples (
  server_id INTEGER NOT NULL,
  minute INTEGER NOT NULL,
  at INTEGER NOT NULL,
  payload TEXT NOT NULL,
  PRIMARY KEY (server_id, minute)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS monitor_samples_at ON monitor_samples(at);
CREATE TABLE IF NOT EXISTS inbounds (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  protocol TEXT NOT NULL,
  port INTEGER NOT NULL,
  transport TEXT NOT NULL DEFAULT 'tcp',
  security TEXT NOT NULL DEFAULT 'none',
  params TEXT NOT NULL DEFAULT '{}',
  core TEXT NOT NULL DEFAULT 'xray',
  enabled INTEGER NOT NULL DEFAULT 1,
  up INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS subscription_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  url TEXT UNIQUE NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  interval_hours INTEGER NOT NULL DEFAULT 0,
  last_try INTEGER NOT NULL DEFAULT 0,
  last_success INTEGER NOT NULL DEFAULT 0,
  next_refresh INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS imported_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  link TEXT NOT NULL,
  fingerprint TEXT UNIQUE NOT NULL,
  source_id INTEGER NOT NULL DEFAULT 0,
  source_pos INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  paused INTEGER NOT NULL DEFAULT 0,
  strategy TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL,
  token TEXT UNIQUE NOT NULL,
  inbound_ids TEXT NOT NULL DEFAULT '[]',
  import_ids TEXT NOT NULL DEFAULT '[]',
  source_ids TEXT NOT NULL DEFAULT '[]',
  imports_only INTEGER NOT NULL DEFAULT 0,
  deployed_only INTEGER NOT NULL DEFAULT 0,
  template_id INTEGER NOT NULL DEFAULT 0,
  traffic_limit INTEGER NOT NULL DEFAULT 0,
  expire_at INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS certs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  domain TEXT NOT NULL DEFAULT '',
  cert_pem TEXT NOT NULL,
  key_pem TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'upload',
  provider TEXT NOT NULL DEFAULT '',
  not_after INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  uuid TEXT NOT NULL,
  password TEXT NOT NULL,
  traffic_limit INTEGER NOT NULL DEFAULT 0,
  expire_at INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  cycle_days INTEGER NOT NULL DEFAULT 0,
  last_reset_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_inbounds (
  user_id INTEGER NOT NULL,
  inbound_id INTEGER NOT NULL,
  PRIMARY KEY (user_id, inbound_id)
);
CREATE TABLE IF NOT EXISTS security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ip_bans (
  ip TEXT PRIMARY KEY,
  reason TEXT NOT NULL DEFAULT '',
  banned_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS templates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_daily (
  date TEXT NOT NULL,
  server_id INTEGER NOT NULL,
  inbound TEXT NOT NULL DEFAULT '',
  user TEXT NOT NULL DEFAULT '',
  up INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (date, server_id, inbound, user)
);
CREATE TABLE IF NOT EXISTS acme_meta (
  cert_name TEXT PRIMARY KEY,
  domain TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  creds TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);
`

// Cert 一张证书
type Cert struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Domain    string `json:"domain"`
	CertPEM   string `json:"cert_pem,omitempty"`
	KeyPEM    string `json:"key_pem,omitempty"`
	Source    string `json:"source"`
	Provider  string `json:"provider"`
	NotAfter  int64  `json:"not_after"`
	CreatedAt int64  `json:"created_at"`
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if _, err := db.Exec(schema + deploymentSchema + fleetSchema + watchSchema + deliverySchema + lineSchema); err != nil {
		db.Close()
		return nil, err
	}
	// Build only from the constant identifiers below. In particular old
	// subscriptions keep their original policy and token after an upgrade.
	for _, column := range []struct{ table, name, definition string }{
		{"sessions", "public_id", "TEXT NOT NULL DEFAULT ''"},
		{"sessions", "login_at", "INTEGER NOT NULL DEFAULT 0"},
		{"sessions", "active_at", "INTEGER NOT NULL DEFAULT 0"},
		{"sessions", "login_ip", "TEXT NOT NULL DEFAULT ''"},
		{"sessions", "device", "TEXT NOT NULL DEFAULT ''"},
		{"inbounds", "up", "INTEGER NOT NULL DEFAULT 0"},
		{"inbounds", "down", "INTEGER NOT NULL DEFAULT 0"},
		{"inbounds", "core", "TEXT NOT NULL DEFAULT 'xray'"},
		{"users", "cycle_days", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "last_reset_at", "INTEGER NOT NULL DEFAULT 0"},
		{"subscriptions", "deployed_only", "INTEGER NOT NULL DEFAULT 0"},
		{"subscriptions", "paused", "INTEGER NOT NULL DEFAULT 0"},
		{"subscriptions", "strategy", "TEXT NOT NULL DEFAULT ''"},
		{"subscriptions", "alerts", "INTEGER NOT NULL DEFAULT 0"},
		{"subscriptions", "template_id", "INTEGER NOT NULL DEFAULT 0"},
		{"subscriptions", "import_ids", "TEXT NOT NULL DEFAULT '[]'"},
		{"subscriptions", "source_ids", "TEXT NOT NULL DEFAULT '[]'"},
		{"imported_nodes", "source_id", "INTEGER NOT NULL DEFAULT 0"},
		{"imported_nodes", "source_pos", "INTEGER NOT NULL DEFAULT 0"},
		{"subscriptions", "imports_only", "INTEGER NOT NULL DEFAULT 0"},
		{"server_meta", "monitor_only", "INTEGER NOT NULL DEFAULT 0"},
		{"server_meta", "node_domain", "TEXT NOT NULL DEFAULT ''"},
	} {
		var n int
		err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?", column.table, column.name).Scan(&n)
		if err == nil && n == 0 {
			_, err = db.Exec("ALTER TABLE " + column.table + " ADD COLUMN " + column.name + " " + column.definition)
		}
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate %s.%s: %w", column.table, column.name, err)
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS import_source ON imported_nodes(source_id,source_pos);
		UPDATE sessions SET public_id=lower(hex(randomblob(16))) WHERE public_id='';
		CREATE INDEX IF NOT EXISTS auth_event_history ON security_events(kind,ip,at);
		CREATE INDEX IF NOT EXISTS sessions_admin ON sessions(admin_id,expires_at)`); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// EnsureAdmin 首次启动创建管理员，返回随机密码（仅首次）
func (s *Store) EnsureAdmin(user string) (string, error) {
	var n int
	_ = s.db.QueryRow("SELECT count(*) FROM admins").Scan(&n)
	if n > 0 {
		return "", nil
	}
	pw := randHex(16)
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)",
		user, string(h), time.Now().Unix())
	return pw, err
}

func (s *Store) CheckLogin(user, pw string) (int64, bool) {
	login, ok := s.VerifyLogin(user, pw)
	return login.id, ok
}

// VerifiedLogin binds the final session insert to the credentials that
// passed the password check, including across the intervening MFA check.
type VerifiedLogin struct {
	id   int64
	hash string
}

func (s *Store) VerifyLogin(user, pw string) (VerifiedLogin, bool) {
	var id int64
	var hash string
	if err := s.db.QueryRow("SELECT id,password_hash FROM admins WHERE username=?", user).Scan(&id, &hash); err != nil {
		return VerifiedLogin{}, false
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) != nil {
		return VerifiedLogin{}, false
	}
	return VerifiedLogin{id, hash}, true
}

var ErrLoginChanged = errors.New("登录凭据已变更，请使用新密码重新登录")

func (s *Store) CreateVerifiedSession(login VerifiedLogin) (string, error) {
	return s.createSession(login, "", "", false)
}

func (s *Store) CreateSession(adminID int64) (string, error) {
	var hash string
	if err := s.db.QueryRow("SELECT password_hash FROM admins WHERE id=?", adminID).Scan(&hash); err != nil {
		return "", err
	}
	return s.CreateVerifiedSession(VerifiedLogin{adminID, hash})
}

func (s *Store) CheckSession(t string) (int64, bool) {
	var id, exp int64
	if err := s.db.QueryRow("SELECT admin_id,expires_at FROM sessions WHERE token=?", t).Scan(&id, &exp); err != nil {
		return 0, false
	}
	if exp <= time.Now().Unix() {
		return 0, false
	}
	return id, true
}

func (s *Store) DeleteSession(t string) { _, _ = s.db.Exec("DELETE FROM sessions WHERE token=?", t) }

// UpdatePassword 修改管理员密码
func (s *Store) UpdatePassword(adminID int64, oldPw, newPw string) error {
	return s.UpdatePasswordFrom(adminID, oldPw, newPw, "")
}

func (s *Store) UpdatePasswordFrom(adminID int64, oldPw, newPw, ip string) error {
	var hash string
	if err := s.db.QueryRow("SELECT password_hash FROM admins WHERE id=?", adminID).Scan(&hash); err != nil {
		return errors.New("账号不存在")
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPw)) != nil {
		return errors.New("原密码不正确")
	}
	return s.changePassword(VerifiedLogin{adminID, hash}, []byte(newPw), "", ip)
}

// A local reset additionally requires the confirmed username, a recovery
// state check and a durable audit record in the same transaction.
func (s *Store) changePassword(login VerifiedLogin, newPw []byte, resetUser, ip string) error {
	if len(newPw) < 6 {
		return errors.New("新密码至少 6 位")
	}
	if len(newPw) > 72 {
		return errors.New("新密码最多 72 字节")
	}
	h, err := bcrypt.GenerateFromPassword(newPw, bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if resetUser != "" {
		if err := checkResetAllowed(tx); err != nil {
			return err
		}
	}
	res, err := tx.Exec("UPDATE admins SET password_hash=? WHERE id=? AND password_hash=? AND (?='' OR username=?)", string(h), login.id, login.hash, resetUser, resetUser)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("管理员密码已更新，请重新登录")
	}
	if _, err = tx.Exec("DELETE FROM sessions WHERE admin_id=?", login.id); err != nil {
		return err
	}
	kind := "password_changed"
	if resetUser != "" {
		kind = "password_reset_local"
	}
	if _, err := tx.Exec(`INSERT INTO security_events(at,ip,kind,username,detail)
		SELECT ?,?,?,username,'已注销该管理员的全部会话' FROM admins WHERE id=?`, time.Now().Unix(), ip, kind, login.id); err != nil {
		return err
	}
	return tx.Commit()
}

// AdminIDBySession 从会话拿管理员 id
func (s *Store) AdminIDBySession(t string) int64 {
	id, ok := s.CheckSession(t)
	if !ok {
		return 0
	}
	return id
}

// ---------- Servers ----------

func (s *Store) ListServers() ([]Server, error) {
	rows, err := s.db.Query("SELECT id,name,address,token,status,agent_version,xray_running,last_seen,created_at FROM servers ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		var x Server
		var run int
		if err := rows.Scan(&x.ID, &x.Name, &x.Address, &x.Token, &x.Status, &x.AgentVer, &run, &x.LastSeen, &x.CreatedAt); err != nil {
			return nil, err
		}
		x.XrayRunning = run == 1
		out = append(out, x)
	}
	return out, nil
}

func (s *Store) GetServer(id int64) (*Server, error) {
	var x Server
	var run int
	err := s.db.QueryRow("SELECT id,name,address,token,status,agent_version,xray_running,last_seen,created_at FROM servers WHERE id=?", id).
		Scan(&x.ID, &x.Name, &x.Address, &x.Token, &x.Status, &x.AgentVer, &run, &x.LastSeen, &x.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	x.XrayRunning = run == 1
	return &x, nil
}

func (s *Store) ServerByToken(tok string) (*Server, error) {
	var x Server
	var run int
	err := s.db.QueryRow("SELECT id,name,address,token,status,agent_version,xray_running,last_seen,created_at FROM servers WHERE token=?", tok).
		Scan(&x.ID, &x.Name, &x.Address, &x.Token, &x.Status, &x.AgentVer, &run, &x.LastSeen, &x.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	x.XrayRunning = run == 1
	return &x, nil
}

func (s *Store) CreateServer(name, address string) (*Server, error) {
	t := randHex(16)
	now := time.Now().Unix()
	res, err := s.db.Exec("INSERT INTO servers(name,address,token,created_at) VALUES(?,?,?,?)", name, address, t, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Server{ID: id, Name: name, Address: address, Token: t, Status: "offline", CreatedAt: now}, nil
}

func (s *Store) UpdateServer(id int64, name, address string) error {
	_, err := s.db.Exec("UPDATE servers SET name=?,address=? WHERE id=?", name, address, id)
	return err
}

func (s *Store) DeleteServer(id int64) error {
	s.samples.mu.Lock()
	defer s.samples.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, query := range []string{
		"DELETE FROM settings WHERE key='" + agentPolicyPrefix + "' || ?",
		"DELETE FROM settings WHERE key='server_cost:' || ?",
		"DELETE FROM monitor_samples WHERE server_id=?",
		"DELETE FROM fleet_daily WHERE server_id=?",
		"DELETE FROM fleet_settings WHERE server_id=?",
		"DELETE FROM watch_incidents WHERE kind='server' AND target=?",
		"DELETE FROM server_deployments WHERE server_id=?",
		"DELETE FROM deployment_history WHERE server_id=?",
		"DELETE FROM deployment_tasks WHERE server_id=?",
		"DELETE FROM deployment_versions WHERE server_id=?",
		"DELETE FROM server_meta WHERE server_id=?",
		"DELETE FROM inbounds WHERE server_id=?",
		"DELETE FROM servers WHERE id=?",
	} {
		if _, err := tx.Exec(query, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	delete(s.samples.lastMinute, id)
	return nil
}

func (s *Store) RotateToken(id int64) (string, error) {
	return s.RotateTokenWithAudit(id, SecurityEvent{})
}

func (s *Store) RotateTokenWithAudit(id int64, event SecurityEvent) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	t := randHex(16)
	var changed int64
	if err = tx.QueryRow("UPDATE servers SET token=? WHERE id=? RETURNING id", t, id).Scan(&changed); err != nil {
		return "", err
	}
	if err = commitWithAudit(tx, event); err != nil {
		return "", err
	}
	return t, nil
}

func (s *Store) MarkServer(id int64, online bool, agentVer string, xray bool) {
	st := "offline"
	if online {
		st = "online"
	}
	run := 0
	if xray {
		run = 1
	}
	if agentVer != "" {
		_, _ = s.db.Exec("UPDATE servers SET status=?,agent_version=?,xray_running=?,last_seen=? WHERE id=?",
			st, agentVer, run, time.Now().Unix(), id)
	} else {
		_, _ = s.db.Exec("UPDATE servers SET status=?,xray_running=?,last_seen=? WHERE id=?", st, run, time.Now().Unix(), id)
	}
}

func (s *Store) TouchServer(id int64) {
	_, _ = s.db.Exec("UPDATE servers SET last_seen=? WHERE id=?", time.Now().Unix(), id)
}

// ---------- Inbounds ----------

func (s *Store) ListInbounds(serverID int64) ([]Inbound, error) {
	q := "SELECT id,server_id,name,protocol,port,transport,security,params,core,enabled,up,down,created_at FROM inbounds"
	args := []any{}
	if serverID > 0 {
		q += " WHERE server_id=?"
		args = append(args, serverID)
	}
	q += " ORDER BY id"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		var x Inbound
		var en int
		if err := rows.Scan(&x.ID, &x.ServerID, &x.Name, &x.Protocol, &x.Port, &x.Transport, &x.Security, &x.Params, &x.Core, &en, &x.Up, &x.Down, &x.CreatedAt); err != nil {
			return nil, err
		}
		x.Enabled = en == 1
		out = append(out, x)
	}
	return out, nil
}

func (s *Store) GetInbound(id int64) (*Inbound, error) {
	var x Inbound
	var en int
	err := s.db.QueryRow("SELECT id,server_id,name,protocol,port,transport,security,params,core,enabled,up,down,created_at FROM inbounds WHERE id=?", id).
		Scan(&x.ID, &x.ServerID, &x.Name, &x.Protocol, &x.Port, &x.Transport, &x.Security, &x.Params, &x.Core, &en, &x.Up, &x.Down, &x.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	x.Enabled = en == 1
	return &x, nil
}

func (s *Store) CreateInbound(x *Inbound) (*Inbound, error) {
	if x.Params == "" {
		x.Params = "{}"
	}
	x.CreatedAt = time.Now().Unix()
	if !x.Enabled {
		// 调用方默认 true；这里只在 false 且显式传入时保持 false
	}
	if x.Core == "" {
		x.Core = "xray"
	}
	res, err := s.db.Exec(`INSERT INTO inbounds(server_id,name,protocol,port,transport,security,params,core,enabled,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, x.ServerID, x.Name, x.Protocol, x.Port, x.Transport, x.Security, x.Params, x.Core, boolInt(x.Enabled), x.CreatedAt)
	if err != nil {
		return nil, err
	}
	x.ID, _ = res.LastInsertId()
	return x, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) UpdateInbound(x *Inbound) error {
	_, err := s.db.Exec(`UPDATE inbounds SET name=?,protocol=?,port=?,transport=?,security=?,params=?,enabled=? WHERE id=?`,
		x.Name, x.Protocol, x.Port, x.Transport, x.Security, x.Params, boolInt(x.Enabled), x.ID)
	return err
}

func (s *Store) DeleteInbound(id int64) error {
	_, err := s.db.Exec("DELETE FROM inbounds WHERE id=?", id)
	return err
}

func (s *Store) DeleteSub(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var remaining int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sub_devices WHERE sub_id=? AND revoked_at=0", id).Scan(&remaining); err != nil {
		return err
	}
	if remaining > 0 {
		return ErrDeviceConflict
	}
	// Retain the device-to-VPS mapping until a successful deployment has
	// actually removed the credentials, including any still in flight.
	if err := tx.QueryRow(`SELECT EXISTS(
		SELECT 1 FROM sub_devices d JOIN (
		    SELECT snapshot FROM server_deployments
		    UNION ALL SELECT snapshot FROM deployment_tasks WHERE receipt_id IS NULL
		) v, json_each(v.snapshot,'$.device_ids') clients, json_each(clients.value) dev
		WHERE d.sub_id=? AND d.id=dev.value
	)`, id).Scan(&remaining); err != nil {
		return err
	}
	if remaining > 0 {
		return ErrDeviceConflict
	}
	for _, query := range []string{"DELETE FROM sub_deliveries WHERE sub_id=?", "DELETE FROM sub_devices WHERE sub_id=?", "DELETE FROM subscriptions WHERE id=?"} {
		if _, err := tx.Exec(query, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CountAll() (servers, inbounds, subs int) {
	_ = s.db.QueryRow("SELECT count(*) FROM servers").Scan(&servers)
	_ = s.db.QueryRow("SELECT count(*) FROM inbounds").Scan(&inbounds)
	_ = s.db.QueryRow("SELECT count(*) FROM subscriptions").Scan(&subs)
	return
}

// AddInboundTraffic 累加某服务器某入站的流量
func (s *Store) AddInboundTraffic(serverID int64, name string, up, down int64) error {
	_, err := s.db.Exec("UPDATE inbounds SET up=up+?, down=down+? WHERE server_id=? AND name=?", up, down, serverID, name)
	return err
}

// ---------- Users ----------

type User struct {
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	UUID         string  `json:"uuid"`
	Password     string  `json:"password"`
	TrafficLimit int64   `json:"traffic_limit"`
	ExpireAt     int64   `json:"expire_at"`
	Used         int64   `json:"used"`
	Enabled      bool    `json:"enabled"`
	Note         string  `json:"note"`
	CycleDays    int64   `json:"cycle_days"`
	LastResetAt  int64   `json:"last_reset_at"`
	InboundIDs   []int64 `json:"inbound_ids"`
	CreatedAt    int64   `json:"created_at"`
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query("SELECT id,name,uuid,password,traffic_limit,expire_at,used,enabled,note,cycle_days,last_reset_at,created_at FROM users ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var en int
		if err := rows.Scan(&u.ID, &u.Name, &u.UUID, &u.Password, &u.TrafficLimit, &u.ExpireAt, &u.Used, &en, &u.Note, &u.CycleDays, &u.LastResetAt, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.Enabled = en != 0
		out = append(out, u)
	}
	rows.Close()
	for i := range out {
		out[i].InboundIDs, _ = s.UserInbounds(out[i].ID)
	}
	return out, nil
}

func (s *Store) GetUser(id int64) (*User, error) {
	var u User
	var en int
	err := s.db.QueryRow("SELECT id,name,uuid,password,traffic_limit,expire_at,used,enabled,note,cycle_days,last_reset_at,created_at FROM users WHERE id=?", id).
		Scan(&u.ID, &u.Name, &u.UUID, &u.Password, &u.TrafficLimit, &u.ExpireAt, &u.Used, &en, &u.Note, &u.CycleDays, &u.LastResetAt, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.Enabled = en != 0
	u.InboundIDs, _ = s.UserInbounds(u.ID)
	return &u, nil
}

func (s *Store) GetUserByUUID(uuid string) (*User, error) {
	var id int64
	if err := s.db.QueryRow("SELECT id FROM users WHERE uuid=?", uuid).Scan(&id); err != nil {
		return nil, err
	}
	return s.GetUser(id)
}

func (s *Store) CreateUser(u *User) error {
	if u.CreatedAt == 0 {
		u.CreatedAt = time.Now().Unix()
	}
	res, err := s.db.Exec("INSERT INTO users(name,uuid,password,traffic_limit,expire_at,used,enabled,note,cycle_days,last_reset_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
		u.Name, u.UUID, u.Password, u.TrafficLimit, u.ExpireAt, u.Used, boolInt(u.Enabled), u.Note, u.CycleDays, u.LastResetAt, u.CreatedAt)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return s.SetUserInbounds(u.ID, u.InboundIDs)
}

func (s *Store) UpdateUser(u *User) error {
	_, err := s.db.Exec("UPDATE users SET name=?,traffic_limit=?,expire_at=?,enabled=?,note=?,cycle_days=? WHERE id=?",
		u.Name, u.TrafficLimit, u.ExpireAt, boolInt(u.Enabled), u.Note, u.CycleDays, u.ID)
	if err != nil {
		return err
	}
	if u.InboundIDs != nil {
		return s.SetUserInbounds(u.ID, u.InboundIDs)
	}
	return nil
}

func (s *Store) DeleteUser(id int64) error {
	_, _ = s.db.Exec("DELETE FROM user_inbounds WHERE user_id=?", id)
	_, err := s.db.Exec("DELETE FROM users WHERE id=?", id)
	return err
}

func (s *Store) SetUserInbounds(userID int64, ids []int64) error {
	if _, err := s.db.Exec("DELETE FROM user_inbounds WHERE user_id=?", userID); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.db.Exec("INSERT OR IGNORE INTO user_inbounds(user_id,inbound_id) VALUES(?,?)", userID, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UserInbounds(userID int64) ([]int64, error) {
	rows, err := s.db.Query("SELECT inbound_id FROM user_inbounds WHERE user_id=?", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

// InboundUsers 某入站下所有启用的用户
func (s *Store) InboundUsers(inboundID int64) ([]User, error) {
	rows, err := s.db.Query(`SELECT u.id,u.name,u.uuid,u.password FROM users u
		JOIN user_inbounds ui ON ui.user_id=u.id WHERE ui.inbound_id=? AND u.enabled=1`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Name, &u.UUID, &u.Password); err == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

func (s *Store) AddUserTraffic(name string, up, down int64) error {
	_, err := s.db.Exec("UPDATE users SET used=used+? WHERE name=?", up+down, name)
	return err
}

// ResetUserCycle 周期重置：用量清零、重新启用
func (s *Store) ResetUserCycle(id int64, now int64) error {
	_, err := s.db.Exec("UPDATE users SET used=0, last_reset_at=?, enabled=1 WHERE id=?", now, id)
	return err
}

func (s *Store) DisableUser(id int64) error {
	_, err := s.db.Exec("UPDATE users SET enabled=0 WHERE id=?", id)
	return err
}

// ---------- Certs ----------

func (s *Store) ListCerts() ([]Cert, error) {
	rows, err := s.db.Query("SELECT id,name,domain,source,provider,not_after,created_at FROM certs ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Cert
	for rows.Next() {
		var c Cert
		if err := rows.Scan(&c.ID, &c.Name, &c.Domain, &c.Source, &c.Provider, &c.NotAfter, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetCertByName(name string) (*Cert, error) {
	return getCertByName(s.db, name)
}

func getCertByName(db interface{ QueryRow(string, ...any) *sql.Row }, name string) (*Cert, error) {
	var c Cert
	err := db.QueryRow("SELECT id,name,domain,cert_pem,key_pem,source,provider,not_after,created_at FROM certs WHERE name=?", name).
		Scan(&c.ID, &c.Name, &c.Domain, &c.CertPEM, &c.KeyPEM, &c.Source, &c.Provider, &c.NotAfter, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpsertCert(c *Cert) error {
	return upsertCert(s.db, c)
}

type certWriter interface {
	Exec(string, ...any) (sql.Result, error)
}

func upsertCert(db certWriter, c *Cert) error {
	if c.CreatedAt == 0 {
		c.CreatedAt = time.Now().Unix()
	}
	_, err := db.Exec(`INSERT INTO certs(name,domain,cert_pem,key_pem,source,provider,not_after,created_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET domain=excluded.domain, cert_pem=excluded.cert_pem,
			key_pem=excluded.key_pem, source=excluded.source, provider=excluded.provider,
			not_after=excluded.not_after`,
		c.Name, c.Domain, c.CertPEM, c.KeyPEM, c.Source, c.Provider, c.NotAfter, c.CreatedAt)
	return err
}

// ---------- 安全事件 / IP 封禁 ----------

type SecurityEvent struct {
	ID       int64  `json:"id"`
	At       int64  `json:"at"`
	IP       string `json:"ip"`
	Kind     string `json:"kind"`
	Username string `json:"username"`
	Detail   string `json:"detail"`
}

type IPBan struct {
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	BannedAt  int64  `json:"banned_at"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *Store) AddSecurityEvent(ip, kind, username, detail string) {
	_, _ = s.db.Exec("INSERT INTO security_events(at,ip,kind,username,detail) VALUES(?,?,?,?,?)",
		time.Now().Unix(), ip, kind, username, detail)
}

func (s *Store) ListSecurityEvents(limit int) ([]SecurityEvent, error) {
	rows, err := s.db.Query("SELECT id,at,ip,kind,username,detail FROM security_events ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecurityEvent
	for rows.Next() {
		var e SecurityEvent
		if err := rows.Scan(&e.ID, &e.At, &e.IP, &e.Kind, &e.Username, &e.Detail); err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Store) BanIP(ip, reason string, ttl int64) {
	exp := int64(0)
	if ttl > 0 {
		exp = time.Now().Unix() + ttl
	}
	_, _ = s.db.Exec(`INSERT INTO ip_bans(ip,reason,banned_at,expires_at) VALUES(?,?,?,?)
		ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, banned_at=excluded.banned_at, expires_at=excluded.expires_at`,
		ip, reason, time.Now().Unix(), exp)
}

func (s *Store) IPBanned(ip string) (bool, int64) {
	var exp int64
	err := s.db.QueryRow("SELECT expires_at FROM ip_bans WHERE ip=?", ip).Scan(&exp)
	if err != nil {
		return false, 0
	}
	now := time.Now().Unix()
	if exp > 0 && exp < now {
		_, _ = s.db.Exec("DELETE FROM ip_bans WHERE ip=?", ip)
		return false, 0
	}
	return true, exp
}

func (s *Store) ListBans() ([]IPBan, error) {
	rows, err := s.db.Query("SELECT ip,reason,banned_at,expires_at FROM ip_bans ORDER BY banned_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IPBan
	for rows.Next() {
		var b IPBan
		if err := rows.Scan(&b.IP, &b.Reason, &b.BannedAt, &b.ExpiresAt); err == nil {
			out = append(out, b)
		}
	}
	return out, nil
}

func (s *Store) UnbanIP(ip string) {
	_, _ = s.db.Exec("DELETE FROM ip_bans WHERE ip=?", ip)
}

// ---------- 订阅模板 ----------

type Template struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	CreatedAt int64  `json:"created_at"`
}

func (s *Store) ListTemplates() ([]Template, error) {
	rows, err := s.db.Query("SELECT id,name,content,created_at FROM templates ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Template
	for rows.Next() {
		var t Template
		if err := rows.Scan(&t.ID, &t.Name, &t.Content, &t.CreatedAt); err == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (s *Store) GetTemplate(id int64) (*Template, error) {
	var t Template
	err := s.db.QueryRow("SELECT id,name,content,created_at FROM templates WHERE id=?", id).
		Scan(&t.ID, &t.Name, &t.Content, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) SaveTemplate(t *Template) error {
	if t.ID == 0 {
		if t.CreatedAt == 0 {
			t.CreatedAt = time.Now().Unix()
		}
		res, err := s.db.Exec("INSERT INTO templates(name,content,created_at) VALUES(?,?,?)", t.Name, t.Content, t.CreatedAt)
		if err != nil {
			return err
		}
		t.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.db.Exec("UPDATE templates SET name=?, content=? WHERE id=?", t.Name, t.Content, t.ID)
	return err
}

func (s *Store) DeleteTemplate(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE subscriptions SET template_id=0 WHERE template_id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM templates WHERE id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- 流量日账 ----------

type DailyTotal struct {
	Date string `json:"date"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

type TrafficRank struct {
	Name string `json:"name"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

func (s *Store) AddDailyTraffic(date string, serverID int64, inbound, user string, up, down int64) error {
	_, err := s.db.Exec(`INSERT INTO traffic_daily(date,server_id,inbound,user,up,down) VALUES(?,?,?,?,?,?)
		ON CONFLICT(date,server_id,inbound,user) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`,
		date, serverID, inbound, user, up, down)
	return err
}

// The current calendar day counts as the last day of the requested interval.
func trafficWindow(days int) (string, string) {
	today := time.Now()
	return today.AddDate(0, 0, 1-days).Format(time.DateOnly), today.Format(time.DateOnly)
}

// DailyTotals uses inbound counters only. User counters attribute some of
// the same bytes to individuals and must not be added to network totals.
func (s *Store) DailyTotals(days int) ([]DailyTotal, error) {
	start, end := trafficWindow(days)
	return dailyTraffic(s.db, start, end, 0)
}

// TrafficByUser 近 days 天按用户汇总
func (s *Store) TrafficByUser(days int, limit int) ([]TrafficRank, error) {
	start, end := trafficWindow(days)
	return userTraffic(s.db, start, end, 0, limit)
}

func (s *Store) TrafficByInbound(days int, limit int) ([]TrafficRank, error) {
	start, end := trafficWindow(days)
	rows, err := inboundTraffic(s.db, start, end, 0, limit)
	if err != nil {
		return nil, err
	}
	var out []TrafficRank
	for _, row := range rows {
		out = append(out, row.TrafficRank)
	}
	return out, nil
}

// ---------- ACME meta ----------

type ACMEMeta struct {
	CertName string `json:"cert_name"`
	Domain   string `json:"domain"`
	Email    string `json:"email"`
	Provider string `json:"provider"`
	Creds    string `json:"creds"`
}

func (s *Store) SaveACMEMeta(m *ACMEMeta) error {
	return saveACMEMeta(s.db, m)
}

func saveACMEMeta(db certWriter, m *ACMEMeta) error {
	_, err := db.Exec(`INSERT INTO acme_meta(cert_name,domain,email,provider,creds) VALUES(?,?,?,?,?)
		ON CONFLICT(cert_name) DO UPDATE SET domain=excluded.domain,email=excluded.email,provider=excluded.provider,creds=excluded.creds`,
		m.CertName, m.Domain, m.Email, m.Provider, m.Creds)
	return err
}

func (s *Store) GetACMEMeta(certName string) (*ACMEMeta, error) {
	var m ACMEMeta
	err := s.db.QueryRow("SELECT cert_name,domain,email,provider,creds FROM acme_meta WHERE cert_name=?", certName).
		Scan(&m.CertName, &m.Domain, &m.Email, &m.Provider, &m.Creds)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// ---------- Settings ----------

func (s *Store) GetSetting(k string) string {
	var v string
	_ = s.db.QueryRow("SELECT value FROM settings WHERE key=?", k).Scan(&v)
	return v
}

func (s *Store) SetSetting(k, v string) error {
	_, err := s.db.Exec("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v)
	return err
}

func (s *Store) DB() *sql.DB { return s.db }

var _ = fmt.Sprintf
var _ = strings.TrimSpace
