package store

import (
	"errors"
	"time"
)

var ErrBatchChanged = errors.New("服务器或草稿已变化，请重新核对")

// CreateBatchInbounds adds all the recommendations for one server or none.
// The caller checks the source revision again inside this transaction so a
// concurrent editor or a repeated POST cannot silently occupy the same port.
func (s *Store) CreateBatchInbounds(id int64, items []Inbound, current func(string, []Inbound) bool) ([]int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var address string
	if err := tx.QueryRow(nodeAddressSQL, id).Scan(&address); err != nil {
		return nil, err
	}
	var monitorOnly bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM server_meta WHERE server_id=? AND monitor_only=1)", id).Scan(&monitorOnly); err != nil {
		return nil, err
	}
	if monitorOnly {
		return nil, ErrBatchChanged
	}
	// Match the enabled draft projection used by DeploymentInputs.
	rows, err := tx.Query(`SELECT id,name,protocol,port,transport,security,params,core
		FROM inbounds WHERE server_id=? AND enabled=1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	existing := []Inbound{}
	for rows.Next() {
		x := Inbound{ServerID: id, Enabled: true}
		if err := rows.Scan(&x.ID, &x.Name, &x.Protocol, &x.Port, &x.Transport, &x.Security, &x.Params, &x.Core); err != nil {
			return nil, err
		}
		existing = append(existing, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !current(address, existing) {
		return nil, ErrBatchChanged
	}
	ids := make([]int64, len(items))
	now := time.Now().Unix()
	for i, in := range items {
		res, err := tx.Exec(`INSERT INTO inbounds(server_id,name,protocol,port,transport,security,params,core,enabled,created_at)
			VALUES(?,?,?,?,?,?,?,?,1,?)`, id, in.Name, in.Protocol, in.Port, in.Transport, in.Security, in.Params, in.Core, now)
		if err != nil {
			return nil, err
		}
		if ids[i], err = res.LastInsertId(); err != nil {
			return nil, err
		}
	}
	return ids, tx.Commit()
}
