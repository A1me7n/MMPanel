package store

import (
	"context"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Only these tables and column names from the local schema are used in SQL.
// Never install executable schema, triggers, or indexes from an uploaded file.
var restoreTables = []string{
	"line_samples",
	"admins", "sessions", "servers", "server_meta", "monitor_samples",
	"inbounds", "subscription_sources", "imported_nodes", "subscriptions", "certs", "users", "user_inbounds",
	"security_events", "ip_bans", "templates", "traffic_daily", "acme_meta",
	"settings", "server_deployments", "deployment_history",
	"fleet_settings", "fleet_daily", "watches", "watch_hours", "watch_incidents",
	"sub_devices", "sub_deliveries", "deployment_tasks", "deployment_versions",
}

var adminHashPattern = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[A-Za-z0-9./]{53}$`)

func importColumns(ctx context.Context, tx *sql.Tx, table string) (string, error) {
	// Support older backups created before the additive migrations in Open.
	// Main owns every identifier. Reject unexpected incoming or derived columns.
	rows, err := tx.QueryContext(ctx, `SELECT m.name, s.name, m.type=s.type AND m.pk=s.pk AND s.hidden=0
		FROM pragma_table_info(?, 'main') AS m
		LEFT JOIN pragma_table_xinfo(?, 'incoming') AS s ON s.name=m.name`, table, table)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name string
		var src sql.NullString
		var valid sql.NullBool
		if err := rows.Scan(&name, &src, &valid); err != nil {
			return "", err
		}
		if !src.Valid {
			switch table + "." + name {
			case "sessions.public_id", "sessions.login_at", "sessions.active_at", "sessions.login_ip", "sessions.device":
				continue
			case "inbounds.up", "inbounds.down", "inbounds.core", "users.cycle_days", "users.last_reset_at",
				"subscriptions.paused", "subscriptions.strategy", "subscriptions.alerts",
				"subscriptions.deployed_only", "subscriptions.template_id", "subscriptions.import_ids", "subscriptions.imports_only",
				"subscriptions.source_ids", "imported_nodes.source_id", "imported_nodes.source_pos",
				"server_meta.monitor_only", "server_meta.node_domain":
				continue
			}
		}
		if !valid.Bool {
			return "", ErrInvalidBackup
		}
		columns = append(columns, `"`+strings.ReplaceAll(name, `"`, `""`)+`"`)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM pragma_table_xinfo(?, 'incoming')", table).Scan(&n); err != nil {
		return "", err
	}
	if n == 0 || n != len(columns) {
		return "", ErrInvalidBackup
	}
	return strings.Join(columns, ","), nil
}

func checkBackupSchema(ctx context.Context, tx *sql.Tx) (map[string]string, error) {
	var invalid int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM incoming.sqlite_schema
		WHERE type NOT IN ('table','index') OR rootpage=0 AND type='table'`).Scan(&invalid); err != nil {
		return nil, err
	}
	if invalid != 0 {
		return nil, ErrInvalidBackup
	}
	var tables int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM incoming.sqlite_schema
		WHERE type='table' AND name NOT GLOB 'sqlite_*'`).Scan(&tables); err != nil {
		return nil, err
	}
	columns := make(map[string]string)
	for _, table := range restoreTables {
		switch table {
		case "line_samples", "monitor_samples", "server_deployments", "deployment_history", "imported_nodes", "subscription_sources",
			"sub_devices", "sub_deliveries", "deployment_tasks", "deployment_versions",
			"fleet_settings", "fleet_daily", "watches", "watch_hours", "watch_incidents":
			var exists bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM incoming.sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists); err != nil {
				return nil, err
			}
			if !exists {
				continue
			}
		}
		fields, err := importColumns(ctx, tx, table)
		if err != nil {
			return nil, err
		}
		columns[table] = fields
	}
	var result string
	if len(columns) != tables {
		return nil, ErrInvalidBackup
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA incoming.integrity_check(1)").Scan(&result); err != nil {
		return nil, err
	}
	if result != "ok" {
		return nil, ErrInvalidBackup
	}
	return columns, nil
}

func checkBackupAdmin(ctx context.Context, tx *sql.Tx) error {
	var hash string
	if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM main.admins
		WHERE id>0 AND length(trim(username))>0 AND length(password_hash)=60 LIMIT 1`).Scan(&hash); err != nil {
		return ErrInvalidBackup
	}
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || !adminHashPattern.MatchString(hash) || cost > 16 {
		return ErrInvalidBackup
	}
	var secret string
	err := tx.QueryRowContext(ctx, "SELECT value FROM main.settings WHERE key='totp_secret'").Scan(&secret)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if secret != "" {
		b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
		if err != nil || len(b) == 0 {
			return ErrInvalidBackup
		}
	}
	return nil
}

func (s *Store) importBackup(ctx context.Context, path string, result *RestoreResult) (map[string]int64, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Use file:///C:/... on Windows. file://C:/... is a remote URI authority.
	file := &url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(absolute), "/"), RawQuery: "mode=ro&immutable=1"}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA trusted_schema=OFF"); err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS incoming", file.String()); err != nil {
		return nil, err
	}
	defer conn.ExecContext(context.Background(), "DETACH DATABASE incoming")
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var pageSize, pages int64
	if err := tx.QueryRowContext(ctx, "PRAGMA incoming.page_size").Scan(&pageSize); err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA incoming.page_count").Scan(&pages); err != nil {
		return nil, err
	}
	if info, err := os.Stat(path); err != nil || info.Size() != pageSize*pages {
		return nil, ErrInvalidBackup
	}
	columns, err := checkBackupSchema(ctx, tx)
	if err != nil {
		return nil, err
	}
	counts := map[string]int64{"servers": 0, "inbounds": 0, "imported_nodes": 0, "subscription_sources": 0, "subscriptions": 0, "users": 0, "certs": 0}
	for _, table := range restoreTables {
		if table == "settings" {
			if err := restoreAllowlist(ctx, tx, columns[table]); err != nil {
				return nil, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM main."+table); err != nil {
			return nil, err
		}
		fields := columns[table]
		if fields == "" || table == "sessions" {
			continue
		}
		res, err := tx.ExecContext(ctx, "INSERT INTO main."+table+"("+fields+") SELECT "+fields+" FROM incoming."+table)
		if err != nil {
			return nil, err
		}
		if _, ok := counts[table]; ok {
			counts[table], err = res.RowsAffected()
			if err != nil {
				return nil, err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM main.settings WHERE key IN ('totp_pending', ?, ?)", restorePlanKey, restoreResultKey); err != nil {
		return nil, err
	}
	// A deleted server ID may still be referenced outside the backup. Restore
	// AUTOINCREMENT counters too, including tables whose last rows were deleted.
	if _, err := tx.ExecContext(ctx, `DELETE FROM main.sqlite_sequence;
		INSERT INTO main.sqlite_sequence(name,seq)
		SELECT name,seq FROM incoming.sqlite_sequence
		WHERE typeof(seq)='integer' AND seq>=0 AND name IN
			(SELECT name FROM main.sqlite_schema WHERE type='table')`); err != nil {
		return nil, err
	}
	if err := checkBackupAdmin(ctx, tx); err != nil {
		return nil, err
	}
	// Never deliver security notices imported from another installation.
	if _, err := tx.ExecContext(ctx, "DELETE FROM main.settings WHERE key=?", LineScheduleKey); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO main.settings(key,value)
		SELECT ?,CAST(COALESCE(MAX(id),0) AS TEXT) FROM main.security_events`, notificationCursor); err != nil {
		return nil, err
	}
	if result != nil {
		result.At = time.Now().Unix()
		data, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO main.settings(key,value) VALUES(?,?)", restoreResultKey, string(data)); err != nil {
			return nil, err
		}
	}
	return counts, tx.Commit()
}
