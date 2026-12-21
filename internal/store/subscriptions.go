package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const subColumns = "id,name,token,inbound_ids,traffic_limit,expire_at,used,created_at,deployed_only,template_id,import_ids,imports_only,source_ids,paused,strategy,alerts"
const selectSub = "SELECT " + subColumns + " FROM subscriptions"

func scanSub(row interface{ Scan(...any) error }) (*Subscription, error) {
	var x Subscription
	err := row.Scan(&x.ID, &x.Name, &x.Token, &x.InboundIDs, &x.TrafficLimit, &x.ExpireAt, &x.Used, &x.CreatedAt, &x.DeployedOnly, &x.TemplateID, &x.ImportIDs, &x.ImportsOnly, &x.SourceIDs, &x.Paused, &x.Strategy, &x.Alerts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &x, nil
}

func (s *Store) ListSubs() ([]Subscription, error) {
	rows, err := s.db.Query(selectSub + " ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Subscription{}
	for rows.Next() {
		x, err := scanSub(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) SubByToken(token string) (*Subscription, error) {
	return scanSub(s.db.QueryRow(selectSub+" WHERE token=?", token))
}

func (s *Store) GetSub(id int64) (*Subscription, error) {
	return scanSub(s.db.QueryRow(selectSub+" WHERE id=?", id))
}

func (s *Store) CreateSub(name string, ids []int64) (*Subscription, error) {
	b, _ := json.Marshal(ids)
	x := &Subscription{Name: name, InboundIDs: string(b)}
	if err := s.InsertSub(x); err != nil {
		return nil, err
	}
	return x, nil
}

func (s *Store) InsertSub(x *Subscription) error {
	x.Token = randHex(24)
	x.CreatedAt = time.Now().Unix()
	if x.ImportIDs == "" {
		x.ImportIDs = "[]"
	}
	if x.SourceIDs == "" {
		x.SourceIDs = "[]"
	}
	res, err := s.db.Exec("INSERT INTO subscriptions(name,token,inbound_ids,traffic_limit,expire_at,created_at,deployed_only,template_id,import_ids,imports_only,source_ids) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
		x.Name, x.Token, x.InboundIDs, x.TrafficLimit, x.ExpireAt, x.CreatedAt, x.DeployedOnly, x.TemplateID, x.ImportIDs, x.ImportsOnly, x.SourceIDs)
	if err != nil {
		return err
	}
	x.ID, err = res.LastInsertId()
	return err
}

func (s *Store) UpdateSub(x *Subscription) error {
	_, err := s.db.Exec("UPDATE subscriptions SET name=?,inbound_ids=?,traffic_limit=?,expire_at=?,deployed_only=?,template_id=?,import_ids=?,imports_only=?,source_ids=? WHERE id=?",
		x.Name, x.InboundIDs, x.TrafficLimit, x.ExpireAt, x.DeployedOnly, x.TemplateID, x.ImportIDs, x.ImportsOnly, x.SourceIDs, x.ID)
	return err
}

func (s *Store) RotateSub(id int64) (*Subscription, error) {
	return s.RotateSubWithAudit(id, SecurityEvent{})
}

func (s *Store) RotateSubWithAudit(id int64, event SecurityEvent) (*Subscription, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	sub, err := scanSub(tx.QueryRow("UPDATE subscriptions SET token=? WHERE id=? RETURNING "+subColumns, randHex(24), id))
	if err != nil || sub == nil {
		return nil, err
	}
	if err = commitWithAudit(tx, event); err != nil {
		return nil, err
	}
	return sub, nil
}
