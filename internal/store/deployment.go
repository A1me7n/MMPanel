package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

const deploymentSchema = `
CREATE TABLE IF NOT EXISTS server_deployments (
  server_id INTEGER PRIMARY KEY,
  snapshot TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deployment_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  at INTEGER NOT NULL,
  version TEXT NOT NULL,
  ok INTEGER NOT NULL,
  error TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS deployment_history_server ON deployment_history(server_id, id);
CREATE TABLE IF NOT EXISTS deployment_tasks (
  task_id TEXT PRIMARY KEY,
  server_id INTEGER NOT NULL,
  version TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  snapshot TEXT NOT NULL,
  receipt_id INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS single_pending_deployment ON deployment_tasks(server_id) WHERE receipt_id IS NULL;
CREATE INDEX IF NOT EXISTS deployment_task_receipt ON deployment_tasks(server_id,receipt_id);
CREATE TABLE IF NOT EXISTS deployment_versions (
  server_id INTEGER NOT NULL,
  version TEXT NOT NULL,
  applied_at INTEGER NOT NULL,
  receipt_id INTEGER NOT NULL,
  template TEXT NOT NULL,
  PRIMARY KEY(server_id,version)
);
`

// Deployment is the last configuration acknowledged by the agent. It contains
// the original inbound credentials needed by subscriptions, never extra users,
// agent tokens, private certificate files or rendered server configurations.
type Deployment struct {
	Version      string            `json:"version"`
	SourceHash   string            `json:"source_hash"`
	AppliedAt    int64             `json:"applied_at"`
	Address      string            `json:"address"`
	Inbounds     []Inbound         `json:"inbounds"`
	Fingerprints map[int64]string  `json:"fingerprints"`
	DeviceIDs    map[int64][]int64 `json:"device_ids,omitempty"`
	SingBox      bool              `json:"sing_box"`
	ManualCheck  []string          `json:"manual_check,omitempty"`
}

type DeploymentReceipt struct {
	TaskID  string `json:"task_id,omitempty"`
	At      int64  `json:"at"`
	Version string `json:"version"`
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
}

func (s *Store) GetDeployment(id int64) (*Deployment, error) {
	return readDeployment(s.db.QueryRow("SELECT snapshot FROM server_deployments WHERE server_id=?", id))
}

func readDeployment(row *sql.Row) (*Deployment, error) {
	var raw []byte
	if err := row.Scan(&raw); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var d Deployment
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// DeploymentInputs exists only while calculating a draft. Read all the
// mutable inputs in one transaction, released before any network operation.
type DeploymentInputs struct {
	Devices  map[int64][]SubDevice `json:"-"`
	Address  string
	Inbounds []Inbound
	Users    map[int64][]User `json:"-"`
	Certs    map[string]Cert  `json:"-"`
	Applied  *Deployment
	History  []DeploymentReceipt
	Task     *DeploymentTask
	Versions []DeploymentVersion
}

func (s *Store) DeploymentInputs(id int64) (*DeploymentInputs, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	d := &DeploymentInputs{
		Inbounds: []Inbound{}, Users: make(map[int64][]User),
		Certs: make(map[string]Cert), History: []DeploymentReceipt{},
	}
	if err := tx.QueryRow(nodeAddressSQL, id).Scan(&d.Address); err != nil {
		return nil, err
	}
	d.Applied, err = readDeployment(tx.QueryRow("SELECT snapshot FROM server_deployments WHERE server_id=?", id))
	if err != nil {
		return nil, err
	}
	// Only select fields that affect deployment. Traffic and timestamps must
	// not invalidate a configuration the administrator has just reviewed.
	query := func(q string, scan func(*sql.Rows) error) error {
		rows, err := tx.Query(q, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	if err := query(`SELECT id,name,protocol,port,transport,security,params,core
		FROM inbounds WHERE server_id=? AND enabled=1 ORDER BY id`, func(r *sql.Rows) error {
		x := Inbound{ServerID: id, Enabled: true}
		if err := r.Scan(&x.ID, &x.Name, &x.Protocol, &x.Port, &x.Transport, &x.Security, &x.Params, &x.Core); err != nil {
			return err
		}
		d.Inbounds = append(d.Inbounds, x)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := d.readSubDevices(tx); err != nil {
		return nil, err
	}
	if err := query(`SELECT i.id,u.name,u.uuid,u.password FROM inbounds i
		JOIN user_inbounds ui ON ui.inbound_id=i.id JOIN users u ON ui.user_id=u.id
		WHERE i.server_id=? AND i.enabled=1 AND u.enabled=1 ORDER BY i.id,u.id`, func(r *sql.Rows) error {
		var iid int64
		var u User
		if err := r.Scan(&iid, &u.Name, &u.UUID, &u.Password); err != nil {
			return err
		}
		d.Users[iid] = append(d.Users[iid], u)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := query(`SELECT name,cert_pem,key_pem FROM certs WHERE name IN (
		SELECT json_extract(params, '$.cert_name') FROM inbounds
		WHERE server_id=? AND enabled=1 AND security='tls' AND json_valid(params))`, func(r *sql.Rows) error {
		var cert Cert
		if err := r.Scan(&cert.Name, &cert.CertPEM, &cert.KeyPEM); err != nil {
			return err
		}
		d.Certs[cert.Name] = cert
		return nil
	}); err != nil {
		return nil, err
	}
	if err := query(`SELECT h.at,h.version,h.ok,h.error,COALESCE(t.task_id,'') FROM deployment_history h
		LEFT JOIN deployment_tasks t ON t.server_id=h.server_id AND t.receipt_id=h.id
		WHERE h.server_id=? ORDER BY h.id DESC LIMIT 10`, func(r *sql.Rows) error {
		var receipt DeploymentReceipt
		if err := r.Scan(&receipt.At, &receipt.Version, &receipt.OK, &receipt.Error, &receipt.TaskID); err != nil {
			return err
		}
		d.History = append(d.History, receipt)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := query(`SELECT task_id,version,started_at FROM deployment_tasks WHERE server_id=? AND receipt_id IS NULL`, func(r *sql.Rows) error {
		d.Task = new(DeploymentTask)
		return r.Scan(&d.Task.ID, &d.Task.Version, &d.Task.StartedAt)
	}); err != nil {
		return nil, err
	}
	if err := query(`SELECT version,applied_at,json_array_length(template) FROM deployment_versions WHERE server_id=? ORDER BY receipt_id DESC LIMIT 10`, func(r *sql.Rows) error {
		var v DeploymentVersion
		if err := r.Scan(&v.Version, &v.AppliedAt, &v.Count); err != nil {
			return err
		}
		d.Versions = append(d.Versions, v)
		return nil
	}); err != nil {
		return nil, err
	}
	return d, tx.Commit()
}

// RecordDeployment atomically commits a receipt and, on success only, the
// previously captured snapshot. A late response cannot resurrect a deleted VPS.
func (s *Store) RecordDeployment(id int64, receipt DeploymentReceipt, snapshot *Deployment) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`INSERT INTO deployment_history(server_id,at,version,ok,error)
		SELECT id,?,?,?,? FROM servers WHERE id=?`, receipt.At, receipt.Version, receipt.OK, receipt.Error, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return sql.ErrNoRows
	}
	receiptID, err := result.LastInsertId()
	if err != nil {
		return err
	}
	if receipt.TaskID != "" {
		res, err := tx.Exec(`UPDATE deployment_tasks SET snapshot='',receipt_id=? WHERE server_id=? AND task_id=? AND version=? AND receipt_id IS NULL`,
			receiptID, id, receipt.TaskID, receipt.Version)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrDeploymentChanged
		}
	}
	if receipt.OK {
		if snapshot == nil || snapshot.Version != receipt.Version || snapshot.AppliedAt != receipt.At {
			return errors.New("部署快照和回执不匹配")
		}
		// On first upgrade, retain the pre-upgrade successful version too.
		prev, err := readDeployment(tx.QueryRow(`SELECT snapshot FROM server_deployments WHERE server_id=?
			AND NOT EXISTS(SELECT 1 FROM deployment_versions WHERE server_id=?)`, id, id))
		if err != nil {
			return err
		}
		if prev != nil && prev.Version != receipt.Version {
			if err := archiveDeployment(tx, id, 0, prev); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO server_deployments(server_id,snapshot) VALUES(?,?)
			ON CONFLICT(server_id) DO UPDATE SET snapshot=excluded.snapshot`, id, string(raw)); err != nil {
			return err
		}
		if err := archiveDeployment(tx, id, receiptID, snapshot); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM deployment_history WHERE server_id=? AND id NOT IN
		(SELECT id FROM deployment_history WHERE server_id=? ORDER BY id DESC LIMIT 10)`, id, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM deployment_tasks WHERE server_id=? AND receipt_id IS NOT NULL AND
		receipt_id NOT IN (SELECT id FROM deployment_history WHERE server_id=?)`, id, id); err != nil {
		return err
	}
	return tx.Commit()
}
