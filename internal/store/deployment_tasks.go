package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

var ErrDeploymentChanged = errors.New("任务或草稿已变化，请重新核对")

type DeploymentTask struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	StartedAt int64  `json:"started_at"`
}

// Store only the same subscription snapshot used by RecordDeployment. Until
// the result is known it is private to this task and cannot reach subscribers.
func (s *Store) StartDeployment(id int64, task DeploymentTask, snapshot *Deployment) error {
	if task.ID == "" || task.Version == "" || snapshot == nil || task.Version != snapshot.Version {
		return ErrDeploymentChanged
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`INSERT INTO deployment_tasks(task_id, server_id, version, started_at, snapshot)
		SELECT ?,id,?,?,? FROM servers WHERE id=? ON CONFLICT DO NOTHING`, task.ID, task.Version, task.StartedAt, string(raw), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrDeploymentChanged
	}
	return nil
}

// DeploymentProgress counts unconfirmed requests without reading any private
// deployment snapshot. Completed failures are visible in deployment history.
func (s *Store) DeploymentProgress(before int64) (pending, late int, latest int64, err error) {
	err = s.db.QueryRow(`SELECT count(*), count(*) FILTER (WHERE started_at<=?),
		max(coalesce(max(started_at),0),coalesce((SELECT max(at) FROM deployment_history),0))
		FROM deployment_tasks WHERE receipt_id IS NULL`, before).Scan(&pending, &late, &latest)
	return
}

func (s *Store) PendingDeployment(id int64, taskID string) (*Deployment, error) {
	return readDeployment(s.db.QueryRow(`SELECT snapshot FROM deployment_tasks
		WHERE server_id=? AND task_id=? AND receipt_id IS NULL`, id, taskID))
}

type DeploymentVersion struct {
	Version   string `json:"version"`
	AppliedAt int64  `json:"applied_at"`
	Count     int    `json:"count"`
}

// Explicit allowlist. Do not copy Params, user/device bindings, certificate
// data, addresses or the hashes used for comparison into rollback history.
type DeploymentListener struct {
	ID                        int64
	Name, Protocol            string
	Port                      int
	Transport, Security, Core string
}

func archiveDeployment(tx *sql.Tx, id, receiptID int64, d *Deployment) error {
	template := make([]DeploymentListener, 0, len(d.Inbounds))
	for _, in := range d.Inbounds {
		template = append(template, DeploymentListener{in.ID, in.Name, in.Protocol, in.Port, in.Transport, in.Security, in.Core})
	}
	raw, err := json.Marshal(template)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT OR REPLACE INTO deployment_versions(server_id,version,applied_at,receipt_id,template)
		VALUES(?,?,?,?,?)`, id, d.Version, d.AppliedAt, receiptID, string(raw)); err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM deployment_versions WHERE server_id=? AND version NOT IN
		(SELECT version FROM deployment_versions WHERE server_id=? ORDER BY receipt_id DESC LIMIT 10)`, id, id)
	return err
}

func deploymentDraft(tx *sql.Tx, id int64) ([]Inbound, error) {
	rows, err := tx.Query(`SELECT id,name,protocol,port,transport,security,params,core,enabled FROM inbounds
		WHERE server_id=? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Inbound
	for rows.Next() {
		in := Inbound{ServerID: id}
		if err := rows.Scan(&in.ID, &in.Name, &in.Protocol, &in.Port, &in.Transport, &in.Security, &in.Params, &in.Core, &in.Enabled); err != nil {
			return nil, err
		}
		list = append(list, in)
	}
	return list, rows.Err()
}

// Rebuild inside the write transaction so disabled listeners (absent from
// normal draft revisions) and concurrent edits are also protected by preview.
func (s *Store) RestoreDeploymentDraft(id int64, version string, event SecurityEvent,
	build func([]Inbound, []DeploymentListener) ([]Inbound, error)) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var data string
	if err := tx.QueryRow(`SELECT d.template FROM deployment_versions d
		JOIN servers s ON s.id=d.server_id LEFT JOIN server_meta m ON m.server_id=s.id
		WHERE s.id=? AND d.version=? AND COALESCE(m.monitor_only,0)=0
		AND NOT EXISTS (SELECT 1 FROM deployment_tasks WHERE server_id=s.id AND receipt_id IS NULL)`, id, version).Scan(&data); err != nil {
		return err
	}
	var template []DeploymentListener
	if err := json.Unmarshal([]byte(data), &template); err != nil || template == nil {
		return ErrDeploymentChanged
	}
	before, err := deploymentDraft(tx, id)
	if err != nil {
		return err
	}
	after, err := build(before, template)
	if err != nil || after == nil {
		return err // Preview never commits anything.
	}
	if len(after) != len(before) {
		return ErrDeploymentChanged
	}
	for i, in := range after {
		if in.ID != before[i].ID || in.ServerID != id {
			return ErrDeploymentChanged
		}
		if in == before[i] {
			continue
		}
		// Intentionally leave Params and all user/device associations intact.
		if _, err = tx.Exec(`UPDATE inbounds SET name=?,port=?,transport=?,security=?,enabled=?
			WHERE id=? AND server_id=?`, in.Name, in.Port, in.Transport, in.Security, in.Enabled, in.ID, id); err != nil {
			return err
		}
	}
	return commitWithAudit(tx, event)
}
