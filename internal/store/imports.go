package store

import (
	"database/sql"
	"errors"
)

type ImportedNode struct {
	ID            int64
	SourceID      int64
	SourceName    string
	SourceEnabled bool
	Name          string
	Link          string `json:"-"`
	Enabled       bool
}

var ErrDuplicateImport = errors.New("duplicate import")

const importSelect = `SELECT n.id,n.name,n.link,n.enabled,n.source_id,coalesce(s.name,''),n.source_id=0 OR coalesce(s.enabled,0)
	FROM imported_nodes n LEFT JOIN subscription_sources s ON n.source_id=s.id`

func (s *Store) ListImports() ([]ImportedNode, error) {
	return s.readImports(" ORDER BY n.source_id,n.source_pos,n.id DESC")
}

// Fetch a single consistent snapshot even when an upstream refresh commits
// while the subscription is being built.
func (s *Store) SelectedImports(importIDs, sourceIDs string) ([]ImportedNode, error) {
	if importIDs == "" {
		importIDs = "[]"
	}
	if sourceIDs == "" {
		sourceIDs = "[]"
	}
	return s.readImports(` WHERE n.id IN (SELECT value FROM json_each(?))
		OR n.source_id IN (SELECT value FROM json_each(?) WHERE value>0)
		ORDER BY n.source_id,n.source_pos,n.id`, importIDs, sourceIDs)
}

func (s *Store) SourceImports(id int64) ([]ImportedNode, error) {
	return s.readImports(" WHERE n.source_id=? ORDER BY n.source_pos,n.id", id)
}

func (s *Store) readImports(where string, args ...any) ([]ImportedNode, error) {
	rows, err := s.db.Query(importSelect+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ImportedNode
	for rows.Next() {
		var x ImportedNode
		if err := rows.Scan(&x.ID, &x.Name, &x.Link, &x.Enabled, &x.SourceID, &x.SourceName, &x.SourceEnabled); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) GetImport(id int64) (*ImportedNode, error) {
	x := &ImportedNode{ID: id}
	err := s.db.QueryRow(importSelect+" WHERE n.id=?", id).Scan(&x.ID, &x.Name, &x.Link, &x.Enabled, &x.SourceID, &x.SourceName, &x.SourceEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return x, err
}

func (s *Store) SaveImport(x *ImportedNode, fingerprint string) error {
	var err error
	if x.ID == 0 {
		err = s.db.QueryRow("INSERT INTO imported_nodes(name,link,fingerprint,enabled) VALUES(?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING RETURNING id", x.Name, x.Link, fingerprint, x.Enabled).Scan(&x.ID)
	} else if x.SourceID > 0 {
		// Never write stale source credentials back from a simultaneous toggle.
		err = s.db.QueryRow("UPDATE imported_nodes SET enabled=? WHERE id=? AND source_id=? RETURNING id", x.Enabled, x.ID, x.SourceID).Scan(&x.ID)
	} else {
		err = s.db.QueryRow("UPDATE OR IGNORE imported_nodes SET name=?,link=?,fingerprint=?,enabled=? WHERE id=? AND source_id=0 RETURNING id", x.Name, x.Link, fingerprint, x.Enabled, x.ID).Scan(&x.ID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDuplicateImport
	}
	return err
}

func (s *Store) DeleteImport(id int64) error {
	_, err := s.db.Exec("DELETE FROM imported_nodes WHERE id=? AND source_id=0", id)
	return err
}
