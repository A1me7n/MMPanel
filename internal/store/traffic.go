package store

import "database/sql"

type ServerTraffic struct {
	TrafficRank
	ServerID int64 `json:"server_id"`
}

type TrafficReport struct {
	Totals   []DailyTotal
	Users    []TrafficRank
	Inbounds []ServerTraffic
	Servers  []ServerTraffic
}

type trafficQuery interface {
	Query(string, ...any) (*sql.Rows, error)
}

func dailyTraffic(q trafficQuery, start, end string, id int64) ([]DailyTotal, error) {
	rows, err := q.Query(`SELECT date,SUM(up),SUM(down) FROM traffic_daily
		WHERE inbound!='' AND date BETWEEN ? AND ? AND (?=0 OR server_id=?)
		GROUP BY date ORDER BY date`, start, end, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DailyTotal
	for rows.Next() {
		var d DailyTotal
		if err := rows.Scan(&d.Date, &d.Up, &d.Down); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func userTraffic(q trafficQuery, start, end string, id int64, limit int) ([]TrafficRank, error) {
	rows, err := q.Query(`SELECT user,SUM(up),SUM(down) FROM traffic_daily
		WHERE user!='' AND date BETWEEN ? AND ? AND (?=0 OR server_id=?)
		GROUP BY user ORDER BY SUM(up)+SUM(down) DESC,user LIMIT ?`, start, end, id, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficRank
	for rows.Next() {
		var r TrafficRank
		if err := rows.Scan(&r.Name, &r.Up, &r.Down); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func inboundTraffic(q trafficQuery, start, end string, id int64, limit int) ([]ServerTraffic, error) {
	return serverTrafficRows(q, `SELECT server_id,inbound,SUM(up),SUM(down) FROM traffic_daily
		WHERE inbound!='' AND date BETWEEN ? AND ? AND (?=0 OR server_id=?)
		GROUP BY server_id,inbound ORDER BY SUM(up)+SUM(down) DESC,server_id,inbound LIMIT ?`, start, end, id, id, limit)
}

func serverTrafficRows(q trafficQuery, query string, args ...any) ([]ServerTraffic, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServerTraffic
	for rows.Next() {
		var r ServerTraffic
		if err := rows.Scan(&r.ServerID, &r.Name, &r.Up, &r.Down); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Read the chart and rankings from the same snapshot. Keep historic server IDs
// available after deletion without ever returning a server token or address.
func (s *Store) TrafficReport(days int, id int64) (TrafficReport, error) {
	var r TrafficReport
	tx, err := s.db.Begin()
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	start, end := trafficWindow(days)
	r.Totals, err = dailyTraffic(tx, start, end, id)
	if err != nil {
		return r, err
	}
	r.Users, err = userTraffic(tx, start, end, id, 10)
	if err != nil {
		return r, err
	}
	r.Inbounds, err = inboundTraffic(tx, start, end, id, 10)
	if err != nil {
		return r, err
	}
	// Server choices include live servers with no traffic. The per-server
	// breakdown is shown only in the unfiltered view.
	r.Servers, err = serverTrafficRows(tx, `WITH targets AS (
			SELECT id FROM servers UNION SELECT server_id FROM traffic_daily WHERE date BETWEEN ? AND ? OR server_id=?
		), usage AS (
			SELECT server_id,SUM(up) AS u,SUM(down) AS d FROM traffic_daily
			WHERE inbound!='' AND date BETWEEN ? AND ? AND (?=0 OR server_id=?) GROUP BY server_id
		)
		SELECT t.id,coalesce(s.name,'已删除的服务器'),coalesce(u,0),coalesce(d,0)
		FROM targets t LEFT JOIN servers s ON t.id=s.id LEFT JOIN usage f ON f.server_id=t.id
		ORDER BY coalesce(u+d,0) DESC,t.id`, start, end, id, start, end, id, id)
	if err != nil {
		return r, err
	}
	return r, tx.Commit()
}
