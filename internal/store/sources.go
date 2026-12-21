package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// SubscriptionSource URLs contain authentication tokens. They only ever leave
// storage for the restricted fetcher or a database backup.
type SubscriptionSource struct {
	SourceMetadata
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	URL           string `json:"-"`
	Enabled       bool   `json:"enabled"`
	IntervalHours int    `json:"interval_hours"`
	LastTry       int64  `json:"last_try"`
	LastSuccess   int64  `json:"last_success"`
	NextRefresh   int64  `json:"next_refresh"`
	Count         int    `json:"count"`
	Skipped       int    `json:"skipped"`
	Failures      int    `json:"-"`
	Error         string `json:"error"`
}

type SourceNode struct {
	ID          int64
	Name        string
	Link        string `json:"-"`
	Fingerprint string `json:"-"`
	Disabled    bool
}

var ErrDuplicateSource = errors.New("duplicate source")
var ErrSourceChanged = errors.New("source changed")

const sourceSelect = `SELECT id,name,url,enabled,interval_hours,last_try,last_success,next_refresh,skipped,failures,error,
	coalesce((SELECT value FROM settings WHERE key='source_meta:'||s.id),'{}'),
	(SELECT count(*) FROM imported_nodes n WHERE n.source_id=s.id) FROM subscription_sources s`

func scanSource(row interface{ Scan(...any) error }) (*SubscriptionSource, error) {
	var x SubscriptionSource
	var meta string
	err := row.Scan(&x.ID, &x.Name, &x.URL, &x.Enabled, &x.IntervalHours, &x.LastTry, &x.LastSuccess, &x.NextRefresh, &x.Skipped, &x.Failures, &x.Error, &meta, &x.Count)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(meta), &x.SourceMetadata); err != nil {
		return nil, err
	}
	return &x, nil
}

func (s *Store) GetSource(id int64) (*SubscriptionSource, error) {
	return scanSource(s.db.QueryRow(sourceSelect+" WHERE id=?", id))
}

func (s *Store) ListSources() ([]SubscriptionSource, error) {
	rows, err := s.db.Query(sourceSelect + " ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SubscriptionSource
	for rows.Next() {
		x, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// A nil node slice updates metadata or records failure without replacing any
// links. A successful refresh swaps the entire upstream snapshot atomically.
func (s *Store) SaveSource(x *SubscriptionSource, nodes []SourceNode) error {
	if len(nodes) == 0 && (x.ID == 0 || nodes != nil) {
		return errors.New("empty snapshot")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM subscription_sources WHERE url=? AND id<>?)", x.URL, x.ID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrDuplicateSource
	}
	id := x.ID
	if id == 0 {
		if err = tx.QueryRow("INSERT INTO subscription_sources(name,url) VALUES(?,?) RETURNING id", x.Name, x.URL).Scan(&id); err != nil {
			return err
		}
	}
	meta, err := saveSourceMetadata(tx, id, x, nodes)
	if err != nil {
		return err
	}
	row := tx.QueryRow(`UPDATE subscription_sources SET name=?,url=?,enabled=?,interval_hours=?,last_try=?,last_success=?,
		next_refresh=?,skipped=?,failures=?,error=? WHERE id=? RETURNING id`, x.Name, x.URL, x.Enabled, x.IntervalHours, x.LastTry, x.LastSuccess, x.NextRefresh, x.Skipped, x.Failures, x.Error, id)
	if err = row.Scan(&id); err != nil {
		return err
	}
	if nodes != nil {
		if _, err = tx.Exec("UPDATE imported_nodes SET source_pos=-1 WHERE source_id=?", id); err != nil {
			return err
		}
		for pos, n := range nodes {
			// Scope the unique constraint to this source. Different providers
			// and manually imported links have independent lifecycles.
			key := fmt.Sprintf("src:%d:%s", id, n.Fingerprint)
			if n.ID == 0 {
				_, err = tx.Exec(`INSERT INTO imported_nodes(name,link,fingerprint,source_id,source_pos,enabled) VALUES(?,?,?,?,?,?)`, n.Name, n.Link, key, id, pos, !n.Disabled)
			} else {
				var result sql.Result
				result, err = tx.Exec(`UPDATE imported_nodes SET name=?,link=?,fingerprint=?,source_pos=? WHERE source_id=? AND id=? AND source_pos=-1`, n.Name, n.Link, key, pos, id, n.ID)
				if err == nil {
					if count, e := result.RowsAffected(); e != nil || count != 1 {
						return ErrSourceChanged
					}
				}
			}
			if err != nil {
				return err
			}
		}
		if _, err = tx.Exec("DELETE FROM imported_nodes WHERE source_id=? AND source_pos=-1", id); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	x.ID = id
	x.SourceMetadata = meta
	if nodes != nil {
		x.Count = len(nodes)
	}
	return nil
}

func (s *Store) DeleteSource(id int64) error {
	if id <= 0 {
		return ErrSourceChanged
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM imported_nodes WHERE source_id=?", id); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM subscription_sources WHERE id=?", id); err != nil {
		return err
	}
	if err := deleteSourceMetadata(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}
