package store

import "database/sql"

// Keep the original machine address available for diagnostics and DNS.
const nodeAddressSQL = `SELECT COALESCE(NULLIF(m.node_domain,''),s.address)
 FROM servers s LEFT JOIN server_meta m ON m.server_id=s.id WHERE s.id=?`

func (s *Store) NodeAddress(id int64) (string, error) {
	var addr string
	err := s.db.QueryRow(nodeAddressSQL, id).Scan(&addr)
	return addr, err
}

func (s *Store) SetNodeDomain(id int64, domain string) error {
	result, err := s.db.Exec(`INSERT INTO server_meta(server_id,node_domain)
 SELECT id,? FROM servers WHERE id=? ON CONFLICT(server_id) DO UPDATE SET node_domain=excluded.node_domain`, domain, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}
