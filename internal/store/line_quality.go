package store

import (
	"encoding/json"
	"errors"
	"time"
)

const lineSchema = `
CREATE TABLE IF NOT EXISTS line_samples(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 target TEXT NOT NULL, stamp TEXT NOT NULL, at INTEGER NOT NULL,
 tcp INTEGER NOT NULL, latency INTEGER NOT NULL, result TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS samples_by_time ON line_samples(at);
CREATE INDEX IF NOT EXISTS samples_by_target ON line_samples(target,id);
`
const LineScheduleKey = "_line_schedule_v1"
const LineRoleKey = "_line_roles_v1"

type LineSample struct {
	At      int64  `json:"at"`
	TCP     int64  `json:"tcp"`
	Latency int64  `json:"latency"`
	Result  string `json:"result"`
	Detail  string `json:"detail"`
}

func (s *Store) SaveLineSample(target, stamp string, p LineSample) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec("INSERT INTO line_samples(target,stamp,at,tcp,latency,result,detail) VALUES(?,?,?,?,?,?,?)", target, stamp, p.At, p.TCP, p.Latency, p.Result, p.Detail)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM line_samples WHERE at<? OR (target=? AND stamp<>?)", p.At-86400, target, stamp); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) LineSamples(stamps map[string]string) (map[string][]LineSample, error) {
	now := time.Now().Unix()
	rows, err := s.db.Query("SELECT target,stamp,at,tcp,latency,result,detail FROM line_samples WHERE at BETWEEN ? AND ? ORDER BY id DESC LIMIT 30000", now-86400, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]LineSample{}
	for rows.Next() {
		var key, stamp string
		var p LineSample
		if err := rows.Scan(&key, &stamp, &p.At, &p.TCP, &p.Latency, &p.Result, &p.Detail); err != nil {
			return nil, err
		}
		if stamps[key] == stamp && stamp != "" && len(out[key]) < 1440 {
			out[key] = append(out[key], p)
		}
	}
	return out, rows.Err()
}

func (s *Store) LineRoles() (map[string]string, error) {
	raw, err := s.ReadSetting(LineRoleKey)
	if err != nil {
		return nil, err
	}
	roles := map[string]string{}
	if raw != "" && (json.Unmarshal([]byte(raw), &roles) != nil || roles == nil) {
		return nil, errors.New("无法读取线路标记")
	}
	return roles, nil
}
