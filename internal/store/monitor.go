package store

import (
	"database/sql"
	"encoding/json"
	"sync"
	"time"

	"mmpanel/internal/monitor"
)

const sampleRetention = 7 * 24 * time.Hour

type ServerMeta struct {
	NodeDomain      string `json:"node_domain"`
	LastMonitorOnly bool   `json:"-"`
	Group           string `json:"group"`
	Note            string `json:"note"`
	ExpiresAt       int64  `json:"expires_at"`
}

// Retain the last observed mode while offline. Never grant write access
// from this hint. Only the active connection determines capabilities.
func (s *Store) RecordAgentMode(id int64, monitorOnly bool) error {
	_, err := s.db.Exec(`INSERT INTO server_meta(server_id,monitor_only)
	SELECT id,? FROM servers WHERE id=?
	ON CONFLICT(server_id) DO UPDATE SET monitor_only=excluded.monitor_only`, monitorOnly, id)
	return err
}

func (s *Store) SaveServerMeta(id int64, meta ServerMeta) error {
	return s.SaveFleet(id, meta, nil)
}

// An older client may edit metadata without knowing about fleet settings.
// In that case the existing billing cycle and coordinates stay intact.
func (s *Store) SaveFleet(id int64, meta ServerMeta, settings *FleetSettings) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`
		INSERT INTO server_meta(server_id, group_name, note, expires_at)
		SELECT id, ?, ?, ? FROM servers WHERE id=?
		ON CONFLICT(server_id) DO UPDATE SET
			group_name=excluded.group_name, note=excluded.note, expires_at=excluded.expires_at`,
		meta.Group, meta.Note, meta.ExpiresAt, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if settings != nil {
		if err := settings.save(tx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListServerMeta() (map[int64]ServerMeta, error) {
	rows, err := s.db.Query("SELECT server_id, group_name, note, expires_at, monitor_only, node_domain FROM server_meta")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]ServerMeta)
	for rows.Next() {
		var id int64
		var meta ServerMeta
		if err := rows.Scan(&id, &meta.Group, &meta.Note, &meta.ExpiresAt, &meta.LastMonitorOnly, &meta.NodeDomain); err != nil {
			return nil, err
		}
		out[id] = meta
	}
	return out, rows.Err()
}

// 心跳频率高于历史采样频率。内存过滤同一分钟的重复写入，数据库主键负责进程重启后的去重。
type sampleCache struct {
	mu          sync.Mutex
	lastMinute  map[int64]int64
	pruneMinute int64
}

func (s *Store) RecordSample(id int64, sample monitor.Sample) error {
	cache := &s.samples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-sampleRetention).Unix()
	if minute := now.Unix() / 60; minute != cache.pruneMinute {
		if _, err := s.db.Exec("DELETE FROM monitor_samples WHERE at < ?", cutoff); err != nil {
			return err
		}
		cache.pruneMinute = minute
	}
	minute := sample.At / 60
	if sample.At < cutoff || cache.lastMinute[id] == minute {
		return nil
	}
	payload, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	// 服务器可能刚被删除。只为仍在列表中的服务器写入历史。
	_, err = s.db.Exec(`
		INSERT INTO monitor_samples(server_id, minute, at, payload)
		SELECT id, ?, ?, ? FROM servers WHERE id=?
		ON CONFLICT(server_id, minute) DO NOTHING`, minute, sample.At, string(payload), id)
	if err != nil {
		return err
	}
	if cache.lastMinute == nil {
		cache.lastMinute = make(map[int64]int64)
	}
	cache.lastMinute[id] = minute
	return nil
}

// SampleHistory 按时间顺序将样本分为至多 500 组，每组只读取最新一条的 JSON。
func (s *Store) SampleHistory(id int64, since int64) ([]monitor.Sample, error) {
	since = max(since, time.Now().Add(-sampleRetention).Unix())
	rows, err := s.db.Query(`
		WITH ranked AS (
			SELECT minute, ntile(500) OVER (ORDER BY minute) AS bucket
			FROM monitor_samples WHERE server_id=? AND minute>=? AND at>=?
		)
		SELECT payload FROM monitor_samples
		WHERE server_id=? AND minute IN (SELECT MAX(minute) FROM ranked GROUP BY bucket)
		ORDER BY minute`, id, since/60, since, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	samples := make([]monitor.Sample, 0)
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var sample monitor.Sample
		if err := json.Unmarshal(payload, &sample); err != nil {
			return nil, err
		}
		samples = append(samples, sample)
	}
	return samples, rows.Err()
}
