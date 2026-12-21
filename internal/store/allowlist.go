package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const allowlistKey = "_admin_allowlist_v1"
const maxAllowlistEntries = 64

var (
	ErrAllowlistInvalid = errors.New("管理 IP 白名单无效")
	ErrAllowlistChanged = errors.New("白名单或登录状态已变化，请刷新后重新核对")
)

type Allowlist struct {
	Enabled  bool     `json:"enabled"`
	Entries  []string `json:"entries"`
	Revision string   `json:"revision"`
	prefixes []netip.Prefix
}

// IPs are stored canonically. Reject rather than silently broadening a CIDR
// that has nonzero host bits, e.g. 192.0.2.2/24 instead of 192.0.2.0/24.
func allowlistPrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" {
			return p, errors.New("不支持带区域标识的地址")
		}
		ip = ip.Unmap()
		p = netip.PrefixFrom(ip, ip.BitLen())
	} else {
		p, err = netip.ParsePrefix(s)
		if err != nil {
			return p, errors.New("请填写 IPv4、IPv6 或 CIDR 网段")
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return p, errors.New("IPv4 映射网段不正确")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
	}
	if p.Bits() == 0 {
		return p, errors.New("不能放行所有地址。如需取消限制，请关闭白名单")
	}
	if p != p.Masked() {
		return p, fmt.Errorf("网段应填写网络地址 %s", p.Masked())
	}
	if p.Addr().IsMulticast() || (p.IsSingleIP() && p.Addr().IsUnspecified()) {
		return p, errors.New("请填写可用的单播地址")
	}
	return p, nil
}

func newAllowlist(enabled bool, entries []string) (Allowlist, error) {
	list := Allowlist{Enabled: enabled, Entries: []string{}}
	if len(entries) > maxAllowlistEntries {
		return list, fmt.Errorf("%w，最多可填写 %d 条", ErrAllowlistInvalid, maxAllowlistEntries)
	}
	seen := map[netip.Prefix]bool{}
	for i, raw := range entries {
		p, err := allowlistPrefix(strings.TrimSpace(raw))
		if err != nil {
			return list, fmt.Errorf("%w，第 %d 条%s", ErrAllowlistInvalid, i+1, err)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		entry := p.String()
		if p.IsSingleIP() {
			entry = p.Addr().String()
		}
		list.Entries = append(list.Entries, entry)
		list.prefixes = append(list.prefixes, p)
	}
	if enabled && len(list.Entries) == 0 {
		return list, fmt.Errorf("%w，请先添加当前 IP", ErrAllowlistInvalid)
	}
	return list, nil
}

func (list Allowlist) Allows(ip netip.Addr) bool {
	if !list.Enabled {
		return true
	}
	for _, p := range list.prefixes {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// A missing row is the upgrade default. A broken row or unavailable database
// must not cause a previously enabled list to allow requests.
func readAllowlist(q interface{ QueryRow(string, ...any) *sql.Row }) (Allowlist, error) {
	var raw string
	err := q.QueryRow("SELECT value FROM settings WHERE key=?", allowlistKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Allowlist{Entries: []string{}, Revision: "initial"}, nil
	}
	if err != nil {
		return Allowlist{}, err
	}
	var saved struct {
		Enabled  *bool    `json:"enabled"`
		Entries  []string `json:"entries"`
		Revision string   `json:"revision"`
	}
	if len(raw) > 8192 || json.Unmarshal([]byte(raw), &saved) != nil || saved.Enabled == nil || saved.Revision == "" || saved.Entries == nil {
		return Allowlist{}, ErrAllowlistInvalid
	}
	list, err := newAllowlist(*saved.Enabled, saved.Entries)
	list.Revision = saved.Revision
	return list, err
}

func (s *Store) ReadAllowlist() (Allowlist, error) { return readAllowlist(s.db) }
func (s *Store) AllowlistEnabled() (bool, error) {
	list, err := s.ReadAllowlist()
	return list.Enabled, err
}

func writeAllowlist(tx *sql.Tx, list Allowlist, kind, username, ip string) error {
	list.Revision = rand.Text()
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", allowlistKey, string(raw)); err != nil {
		return err
	}
	detail := fmt.Sprintf("管理 IP 白名单 · %d 条", len(list.Entries))
	_, err = tx.Exec("INSERT INTO security_events(at,ip,kind,username,detail) VALUES(?,?,?,?,?)", time.Now().Unix(), ip, kind, username, detail)
	return err
}

func (s *Store) SaveAllowlist(enabled bool, entries []string, revision, username, session string, source netip.Addr) error {
	list, err := newAllowlist(enabled, entries)
	if err != nil {
		return err
	}
	if !source.IsValid() || !list.Allows(source) {
		return fmt.Errorf("%w，必须包含当前访问 IP", ErrAllowlistInvalid)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := readAllowlist(tx)
	if err != nil {
		return err
	}
	if revision != current.Revision || !current.Allows(source) {
		return ErrAllowlistChanged
	}
	var valid bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sessions s JOIN admins a ON s.admin_id=a.id
		WHERE s.token=? AND s.expires_at>? AND a.username=?)`, session, time.Now().Unix(), username).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return ErrAllowlistChanged
	}
	kind := "allowlist_disabled"
	if enabled {
		kind = "allowlist_enabled"
	}
	if err := writeAllowlist(tx, list, kind, username, source.String()); err != nil {
		return err
	}
	return tx.Commit()
}

// The access policy belongs to this controller. Restoring an older or off-site
// backup must not disable it or lock the local administrator out.
func restoreAllowlist(ctx context.Context, tx *sql.Tx, fields string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM main.settings WHERE key<>?", allowlistKey); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO main.settings("+fields+") SELECT "+fields+" FROM incoming.settings WHERE key<>?", allowlistKey)
	return err
}

// DisableLocalAllowlist is the offline and online recovery path. It must
// also work if a malformed policy has caused the HTTP gate to fail closed.
func DisableLocalAllowlist(path string) (bool, error) {
	db, err := openLocalMaintenanceDB(path)
	if err != nil {
		return false, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	list, err := readAllowlist(tx)
	if err != nil && !errors.Is(err, ErrAllowlistInvalid) {
		return false, err
	}
	if err == nil && !list.Enabled {
		return false, nil
	}
	if err := db.verify(); err != nil {
		return false, err
	}
	// A new revision invalidates stale browser forms and the previous policy.
	if err := writeAllowlist(tx, Allowlist{Entries: []string{}}, "allowlist_disabled_local", "", "local"); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
