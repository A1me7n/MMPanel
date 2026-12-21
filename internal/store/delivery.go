package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Device IDs are never re-used. An acknowledged deployment only stores these
// IDs, never a copy of the device credentials.
const deliverySchema = `
CREATE TABLE IF NOT EXISTS sub_devices (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 sub_id INTEGER NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL,
 token TEXT UNIQUE, uuid TEXT NOT NULL, password TEXT NOT NULL, revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS device_parent ON sub_devices(sub_id);
CREATE TABLE IF NOT EXISTS sub_deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sub_id INTEGER NOT NULL, device_id INTEGER NOT NULL,
 at INTEGER NOT NULL, client TEXT NOT NULL, network TEXT NOT NULL, format TEXT NOT NULL, version TEXT NOT NULL,
 nodes INTEGER NOT NULL, alerted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS delivery_parent ON sub_deliveries(sub_id,device_id,id);
`

type SubDevice struct {
	ID       int64  `json:"id"`
	SubID    int64  `json:"-"`
	Name     string `json:"name"`
	Created  int64  `json:"created"`
	Revoked  int64  `json:"revoked"`
	Token    string `json:"-"`
	UUID     string `json:"-"`
	Password string `json:"-"`
}

type Delivery struct {
	DeviceID int64  `json:"device_id"`
	At       int64  `json:"at"`
	Client   string `json:"client"`
	Network  string `json:"network"`
	Format   string `json:"format"`
	Version  string `json:"version"`
	Nodes    int    `json:"nodes"`
	Alerted  bool   `json:"alerted"`
}

func SupportsSubDevice(in Inbound) bool {
	switch in.Protocol {
	case "vmess", "vless", "trojan":
		return in.Core == "xray" || in.Core == ""
	case "hysteria2", "anytls", "tuic":
		return in.Core == "sing-box"
	}
	return false
}

func (s *Subscription) IncludesManaged(id int64) bool {
	var ids []int64
	return !s.ImportsOnly && json.Unmarshal([]byte(s.InboundIDs), &ids) == nil && (len(ids) == 0 || slices.Contains(ids, id))
}

// Read scope in the same transaction as each deployment. Link pauses affect
// downloads only. Revocation removes the client from the next reviewed plan.
func (d *DeploymentInputs) readSubDevices(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT d.id,d.uuid,d.password,s.inbound_ids FROM sub_devices d
	 JOIN subscriptions s ON d.sub_id=s.id WHERE d.revoked_at=0 AND s.imports_only=0 ORDER BY d.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	d.Devices = map[int64][]SubDevice{}
	for rows.Next() {
		var dev SubDevice
		var raw string
		if err := rows.Scan(&dev.ID, &dev.UUID, &dev.Password, &raw); err != nil {
			return err
		}
		if dev.UUID == "" || dev.Password == "" {
			return errors.New("无效的设备记录")
		}
		var ids []int64
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			return err
		}
		for _, in := range d.Inbounds {
			if SupportsSubDevice(in) && (len(ids) == 0 || slices.Contains(ids, in.ID)) {
				d.Devices[in.ID] = append(d.Devices[in.ID], dev)
			}
		}
	}
	return rows.Err()
}

var ErrDeviceConflict = errors.New("订阅或设备已变更，或已达 32 台设备上限")

func (s *Store) AddSubDevice(d *SubDevice, event SecurityEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	d.Created = time.Now().Unix()
	res, err := tx.Exec(`INSERT INTO sub_devices(sub_id,name,created_at,token,uuid,password)
	 SELECT id,?,?,?,?,? FROM subscriptions WHERE id=? AND imports_only=0
	 AND (SELECT COUNT(*) FROM sub_devices WHERE sub_id=? AND revoked_at=0)<32
	 AND NOT EXISTS(SELECT 1 FROM sub_devices WHERE sub_id=? AND name=? AND revoked_at=0)`,
		d.Name, d.Created, randHex(24), d.UUID, d.Password, d.SubID, d.SubID, d.SubID, d.Name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrDeviceConflict
	}
	d.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	event.Detail = fmt.Sprintf("订阅 %d · 设备 %d", d.SubID, d.ID)
	return commitWithAudit(tx, event)
}

func (s *Store) RevokeSubDevice(id, deviceID int64, event SecurityEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE sub_devices SET revoked_at=?,token=NULL,uuid='',password='' WHERE id=? AND sub_id=? AND revoked_at=0", time.Now().Unix(), deviceID, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrDeviceConflict
	}
	event.Detail = fmt.Sprintf("订阅 %d · 设备 %d", id, deviceID)
	return commitWithAudit(tx, event)
}

func (s *Store) DeviceByToken(token string) (*SubDevice, error) {
	var d SubDevice
	err := s.db.QueryRow("SELECT id,sub_id,uuid,password FROM sub_devices WHERE token=? AND revoked_at=0", token).Scan(&d.ID, &d.SubID, &d.UUID, &d.Password)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &d, err
}

func (s *Store) SubDeviceToken(id, deviceID int64) (string, error) {
	var t string
	err := s.db.QueryRow("SELECT token FROM sub_devices WHERE sub_id=? AND id=? AND revoked_at=0", id, deviceID).Scan(&t)
	return t, err
}

func (s *Store) SubDevices(id int64) ([]SubDevice, error) {
	rows, err := s.db.Query("SELECT id,name,created_at,revoked_at FROM sub_devices WHERE sub_id=? ORDER BY revoked_at=0 DESC,id DESC", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	devs := []SubDevice{}
	for rows.Next() {
		var d SubDevice
		if err := rows.Scan(&d.ID, &d.Name, &d.Created, &d.Revoked); err != nil {
			return nil, err
		}
		devs = append(devs, d)
	}
	return devs, rows.Err()
}

func (s *Store) UpdateSubAccess(id int64, paused, alerts bool, strategy string, event SecurityEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE subscriptions SET paused=?,alerts=?,strategy=? WHERE id=?", paused, alerts, strategy, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrDeviceConflict
	}
	return commitWithAudit(tx, event)
}

func (s *Store) Deliveries(id int64) ([]Delivery, error) {
	rows, err := s.db.Query(`SELECT device_id,at,client,network,format,version,nodes,alerted
	 FROM sub_deliveries WHERE sub_id=? ORDER BY id DESC LIMIT 100`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var d Delivery
		if err := rows.Scan(&d.DeviceID, &d.At, &d.Client, &d.Network, &d.Format, &d.Version, &d.Nodes, &d.Alerted); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Never store the URL, full UA, raw IP or client configuration. Count only
// successful GETs, and at most one notification per link in a rolling day.
func (s *Store) NoteDelivery(id int64, d Delivery) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Recheck ownership after the response write. A concurrent pause or
	// revocation must not append a new row to a no-longer-active link.
	res, err := tx.Exec(`INSERT INTO sub_deliveries(sub_id,device_id,at,client,network,format,version,nodes)
	SELECT s.id,?,?,?,?,?,?,? FROM subscriptions s WHERE s.id=? AND s.paused=0
	AND (?=0 OR EXISTS(SELECT 1 FROM sub_devices d WHERE d.id=? AND d.sub_id=s.id AND d.revoked_at=0))`,
		d.DeviceID, d.At, d.Client, d.Network, d.Format, d.Version, d.Nodes, id, d.DeviceID, d.DeviceID)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	rid, err := res.LastInsertId()
	if err != nil {
		return false, err
	}
	var send bool
	err = tx.QueryRow(`SELECT alerts AND
	 (SELECT COUNT(DISTINCT network) FROM sub_deliveries WHERE sub_id=? AND device_id=? AND at>=? AND network<>'')>=3
	 AND NOT EXISTS(SELECT 1 FROM sub_deliveries WHERE sub_id=? AND device_id=? AND at>=? AND alerted=1)
	 FROM subscriptions WHERE id=?`, id, d.DeviceID, d.At-3600, id, d.DeviceID, d.At-86400, id).Scan(&send)
	if err != nil {
		return false, err
	}
	var event SecurityEvent
	if send {
		if _, err = tx.Exec("UPDATE sub_deliveries SET alerted=1 WHERE id=?", rid); err != nil {
			return false, err
		}
		event = SecurityEvent{Kind: "subscription_activity", IP: "local", Detail: fmt.Sprintf("订阅 %d · 设备 %d · 1 小时内来自至少 3 个网络", id, d.DeviceID)}
	}
	if _, err = tx.Exec(`DELETE FROM sub_deliveries WHERE sub_id=? AND device_id=? AND NOT (alerted=1 AND at>=?)
	 AND id NOT IN (SELECT id FROM sub_deliveries WHERE sub_id=? AND device_id=? ORDER BY id DESC LIMIT 100)`,
		id, d.DeviceID, d.At-86400, id, d.DeviceID); err != nil {
		return false, err
	}
	return send, commitWithAudit(tx, event)
}
