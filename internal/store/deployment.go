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
`

// Deployment is the last configuration acknowledged by the agent. It contains
// the original inbound credentials needed by subscriptions, never extra users,
// agent tokens, private certificate files or rendered server configurations.
type Deployment struct {
	Version      string           `json:"version"`
	SourceHash   string           `json:"source_hash"`
	AppliedAt    int64            `json:"applied_at"`
	Address      string           `json:"address"`
	Inbounds     []Inbound        `json:"inbounds"`
	Fingerprints map[int64]string `json:"fingerprints"`
	SingBox      bool             `json:"sing_box"`
	ManualCheck  []string         `json:"manual_check,omitempty"`
}

type DeploymentReceipt struct {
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
	Address  string
	Inbounds []Inbound
	Users    map[int64][]User `json:"-"`
	Certs    map[string]Cert  `json:"-"`
	Applied  *Deployment
	History  []DeploymentReceipt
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
	if err := query(`SELECT at,version,ok,error FROM deployment_history
		WHERE server_id=? ORDER BY id DESC LIMIT 10`, func(r *sql.Rows) error {
		var receipt DeploymentReceipt
		if err := r.Scan(&receipt.At, &receipt.Version, &receipt.OK, &receipt.Error); err != nil {
			return err
		}
		d.History = append(d.History, receipt)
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
	if receipt.OK {
		if snapshot == nil || snapshot.Version != receipt.Version || snapshot.AppliedAt != receipt.At {
			return errors.New("部署快照和回执不匹配")
		}
		raw, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO server_deployments(server_id,snapshot) VALUES(?,?)
			ON CONFLICT(server_id) DO UPDATE SET snapshot=excluded.snapshot`, id, string(raw)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM deployment_history WHERE server_id=? AND id NOT IN
		(SELECT id FROM deployment_history WHERE server_id=? ORDER BY id DESC LIMIT 10)`, id, id); err != nil {
		return err
	}
	return tx.Commit()
}
