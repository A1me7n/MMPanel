package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Money is stored as integer hundredths. Nil means unrecorded, 0 means free.
type ServerCost struct {
	Provider      string `json:"provider"`
	PurchasedOn   string `json:"purchased_on"`
	PriceCents    *int64 `json:"price_cents"`
	Currency      string `json:"currency"`
	CycleMonths   int    `json:"cycle_months"`
	ManagementURL string `json:"management_url"`
}

type CostRow struct {
	ServerCost
	ServerID    int64    `json:"server_id"`
	Name        string   `json:"name"`
	Group       string   `json:"group"`
	ExpiresAt   int64    `json:"expires_at"`
	AnnualCents *int64   `json:"annual_cents"`
	Usage       int64    `json:"usage"`
	Mode        string   `json:"mode"`
	TrackedFrom int64    `json:"tracked_from"`
	LastAt      int64    `json:"last_at"`
	Start       int64    `json:"start"`
	Next        int64    `json:"next"`
	CostPerGiB  *float64 `json:"cost_per_gib"`
}

var ErrCostChanged = errors.New("server expiry changed")

func (s *Store) SaveServerCost(id int64, c ServerCost, expiresAt, expected *int64) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old int64
	if err := tx.QueryRow("SELECT coalesce(m.expires_at,0) FROM servers s LEFT JOIN server_meta m ON m.server_id=s.id WHERE s.id=?", id).Scan(&old); err != nil {
		return err
	}
	if expiresAt != nil && expected != nil && *expected != old {
		return ErrCostChanged
	}
	if expiresAt != nil && *expiresAt != old {
		if _, err := tx.Exec(`INSERT INTO server_meta(server_id,expires_at) VALUES(?,?)
			ON CONFLICT(server_id) DO UPDATE SET expires_at=excluded.expires_at`, id, *expiresAt); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", fmt.Sprintf("server_cost:%d", id), string(raw)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ServerCosts(now time.Time) ([]CostRow, error) {
	fleet, err := s.FleetSummaries(now)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT s.id,s.name,coalesce(m.group_name,''),coalesce(m.expires_at,0),c.value
		FROM servers s LEFT JOIN server_meta m ON m.server_id=s.id
		LEFT JOIN settings c ON c.key='server_cost:'||s.id
		ORDER BY coalesce(m.expires_at,0)=0,m.expires_at,s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CostRow{}
	for rows.Next() {
		var x CostRow
		var raw sql.NullString
		if err := rows.Scan(&x.ServerID, &x.Name, &x.Group, &x.ExpiresAt, &raw); err != nil {
			return nil, err
		}
		if raw.Valid {
			if err := json.Unmarshal([]byte(raw.String), &x.ServerCost); err != nil {
				return nil, err
			}
		}
		if f := fleet[x.ServerID]; f != nil {
			x.Usage, x.Mode, x.Start, x.Next = f.Usage, f.Mode, f.Start, f.Next
			x.TrackedFrom, x.LastAt = f.TrackedFrom, f.LastAt
		}
		if x.PriceCents != nil && (x.CycleMonths == 1 || x.CycleMonths == 3 || x.CycleMonths == 12) {
			annual := *x.PriceCents * (12 / int64(x.CycleMonths))
			x.AnnualCents = &annual
			if x.Usage > 0 {
				unit := float64(annual) / 1200 / (float64(x.Usage) / (1 << 30))
				x.CostPerGiB = &unit
			}
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
