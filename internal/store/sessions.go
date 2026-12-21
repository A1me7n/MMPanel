package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// LoginSession uses an independent public reference. Never serialize a cookie
// or accept a displayed device ID as an authentication credential.
type LoginSession struct {
	ID        string `json:"id"`
	Device    string `json:"device"`
	IP        string `json:"ip"`
	LoginAt   int64  `json:"login_at"`
	ActiveAt  int64  `json:"active_at"`
	ExpiresAt int64  `json:"expires_at"`
	Current   bool   `json:"current"`
}

func (s *Store) CreateBrowserSession(login VerifiedLogin, ip, device string) (string, error) {
	return s.createSession(login, ip, device, true)
}

func (s *Store) createSession(login VerifiedLogin, ip, device string, audit bool) (string, error) {
	token := randHex(24)
	now := time.Now().Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO sessions(token,public_id,admin_id,expires_at,login_at,active_at,login_ip,device)
		SELECT ?,?,id,?,?,?,?,? FROM admins WHERE id=? AND password_hash=?`,
		token, randHex(16), now+7*86400, now, now, ip, device, login.id, login.hash)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", ErrLoginChanged
	}
	if audit {
		// The session insert serializes simultaneous logins. Only the first
		// success from this address in the rolling window gets a notice.
		_, err = tx.Exec(`INSERT INTO security_events(at,ip,kind,username,detail)
			SELECT ?,?,'login_ok',a.username,
				CASE WHEN EXISTS(SELECT 1 FROM security_events e WHERE e.kind='login_ok'
					AND e.ip=? AND e.username=a.username AND e.at>=?) THEN '' ELSE 'new_ip' END
			FROM admins a WHERE a.id=?`, now, ip, ip, now-30*86400, login.id)
		if err != nil {
			return "", err
		}
	}
	if _, err = tx.Exec("DELETE FROM sessions WHERE expires_at<=?", now); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// Authentication requires a live administrator. Only persist activity once
// per minute, even when the monitoring page polls multiple times a second.
func (s *Store) ActiveAdmin(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	now := time.Now().Unix()
	var name string
	var at int64
	if err := s.db.QueryRow(`SELECT a.username,s.active_at FROM sessions s JOIN admins a ON s.admin_id=a.id
		WHERE s.token=? AND s.expires_at>?`, token, now).Scan(&name, &at); err != nil {
		return "", false
	}
	if now-at >= 60 {
		_, _ = s.db.Exec("UPDATE sessions SET active_at=? WHERE token=? AND active_at<=?", now, token, now-60)
	}
	return name, true
}

func (s *Store) LoginSessions(token string) ([]LoginSession, error) {
	now := time.Now().Unix()
	rows, err := s.db.Query(`SELECT public_id,device,login_ip,login_at,active_at,expires_at,token=?
		FROM sessions WHERE expires_at>? AND admin_id=(SELECT admin_id FROM sessions WHERE token=? AND expires_at>?)
		ORDER BY token=? DESC, active_at DESC,login_at DESC`, token, now, token, now, token)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []LoginSession{}
	for rows.Next() {
		var v LoginSession
		if err := rows.Scan(&v.ID, &v.Device, &v.IP, &v.LoginAt, &v.ActiveAt, &v.ExpiresAt, &v.Current); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

var ErrSessionMissing = errors.New("登录会话已失效，请刷新")

// Recheck the acting session inside the same write that revokes others.
// This prevents acting on another administrator, even with a valid public ID.
func (s *Store) RevokeSessions(token, ref, ip string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	res, err := tx.Exec(`DELETE FROM sessions WHERE token<>? AND expires_at>? AND (public_id=? OR ?='others')
		AND admin_id=(SELECT admin_id FROM sessions WHERE token=? AND expires_at>?)`, token, now, ref, ref, token, now)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 || ref != "others" && n != 1 {
		return 0, ErrSessionMissing
	}
	_, err = tx.Exec(`INSERT INTO security_events(at,ip,kind,username,detail)
		SELECT ?,?,'session_revoked',a.username,? FROM admins a JOIN sessions s ON s.admin_id=a.id WHERE s.token=?`,
		now, ip, fmt.Sprintf("已注销 %d 个其他会话", n), token)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

const notificationCursor = "_login_alert_cursor_v1"

// Record the threshold crossing exactly once, including when two
// simultaneous verification attempts arrive on the same address.
func (s *Store) RecordLoginFailure(ip, username, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if _, err = tx.Exec("INSERT INTO security_events(at,ip,kind,username,detail) VALUES(?,?,'login_fail',?,?)", now, ip, username, detail); err != nil {
		return err
	}
	res, err := tx.Exec(`INSERT INTO ip_bans(ip,reason,banned_at,expires_at)
		SELECT ?,'10 分钟内验证失败 5 次',?,?
		WHERE (SELECT COUNT(*) FROM security_events WHERE ip=? AND kind='login_fail' AND at>=?)>=5
		ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason,banned_at=excluded.banned_at,expires_at=excluded.expires_at
		WHERE ip_bans.expires_at>0 AND ip_bans.expires_at<?`, ip, now, now+600, ip, now-600, now)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 1 {
		if _, err = tx.Exec("INSERT INTO security_events(at,ip,kind,detail) VALUES(?,?,'login_blocked','10 分钟内验证失败达到 5 次，已临时封禁 10 分钟')", now, ip); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Read committed events so even a separate --reset-password process can
// trigger a notice. Persist the cursor before sending, just like fleet alerts.
func (s *Store) ClaimLoginAlerts(now int64) ([]SecurityEvent, error) {
	var cursor int64
	err := s.db.QueryRow("SELECT CAST(value AS INTEGER) FROM settings WHERE key=?", notificationCursor).Scan(&cursor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT id,at,ip,kind FROM security_events WHERE id>? AND at>=? AND
		((kind='login_ok' AND detail='new_ip') OR kind IN ('login_blocked','password_reset_local','password_changed'))
		ORDER BY id ASC LIMIT 100`, cursor, now-86400)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var batch []SecurityEvent
	for rows.Next() {
		var e SecurityEvent
		if err := rows.Scan(&e.ID, &e.At, &e.IP, &e.Kind); err != nil {
			return nil, err
		}
		batch = append(batch, e)
	}
	if err = rows.Err(); err != nil || len(batch) == 0 {
		return nil, err
	}
	res, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE CAST(value AS INTEGER)=?`, notificationCursor, fmt.Sprint(batch[len(batch)-1].ID), cursor)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, err
	}
	return batch, nil
}
