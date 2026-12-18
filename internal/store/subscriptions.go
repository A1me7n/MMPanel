package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const selectSub = "SELECT id,name,token,inbound_ids,traffic_limit,expire_at,used,created_at,deployed_only,template_id FROM subscriptions"

func scanSub(row interface{ Scan(...any) error }) (*Subscription, error) {
	var x Subscription
	err := row.Scan(&x.ID, &x.Name, &x.Token, &x.InboundIDs, &x.TrafficLimit, &x.ExpireAt, &x.Used, &x.CreatedAt, &x.DeployedOnly, &x.TemplateID)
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
	res, err := s.db.Exec("INSERT INTO subscriptions(name,token,inbound_ids,traffic_limit,expire_at,created_at,deployed_only,template_id) VALUES(?,?,?,?,?,?,?,?)",
		x.Name, x.Token, x.InboundIDs, x.TrafficLimit, x.ExpireAt, x.CreatedAt, x.DeployedOnly, x.TemplateID)
	if err != nil {
		return err
	}
	x.ID, err = res.LastInsertId()
	return err
}

func (s *Store) UpdateSub(x *Subscription) error {
	_, err := s.db.Exec("UPDATE subscriptions SET name=?,inbound_ids=?,traffic_limit=?,expire_at=?,deployed_only=?,template_id=? WHERE id=?",
		x.Name, x.InboundIDs, x.TrafficLimit, x.ExpireAt, x.DeployedOnly, x.TemplateID, x.ID)
	return err
}

func (s *Store) RotateSub(id int64) (*Subscription, error) {
	return scanSub(s.db.QueryRow("UPDATE subscriptions SET token=? WHERE id=? RETURNING id,name,token,inbound_ids,traffic_limit,expire_at,used,created_at,deployed_only,template_id", randHex(24), id))
}
