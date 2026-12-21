package store

import (
	"database/sql"
	"math"
	"math/bits"
	"strings"
	"time"
	"unicode"

	"mmpanel/internal/monitor"
)

// Keep the counter cursor beside the configuration, independent of sampled
// metrics retention. An update to either must never overwrite the other.
const fleetSchema = `
CREATE TABLE IF NOT EXISTS fleet_settings (
  server_id INTEGER PRIMARY KEY,
  location TEXT NOT NULL DEFAULT '' CHECK(length(location)<=80),
  latitude REAL CHECK(latitude BETWEEN -90 AND 90),
  longitude REAL CHECK(longitude BETWEEN -180 AND 180),
  quota_gib INTEGER NOT NULL DEFAULT 0 CHECK(quota_gib BETWEEN 0 AND 1000000),
  reset_day INTEGER NOT NULL DEFAULT 1 CHECK(reset_day BETWEEN 1 AND 31),
  mode TEXT NOT NULL DEFAULT 'total' CHECK(mode IN ('total','upload','download','max')),
  threshold INTEGER NOT NULL DEFAULT 80 CHECK(threshold BETWEEN 0 AND 100),
  tracked_from INTEGER NOT NULL DEFAULT 0,
  last_at INTEGER NOT NULL DEFAULT 0,
  last_rx INTEGER NOT NULL DEFAULT 0,
  last_tx INTEGER NOT NULL DEFAULT 0,
  last_uptime INTEGER NOT NULL DEFAULT 0,
  quota_notice TEXT NOT NULL DEFAULT '',
  expiry_notice TEXT NOT NULL DEFAULT '',
  CHECK ((latitude IS NULL) = (longitude IS NULL))
);
CREATE TABLE IF NOT EXISTS fleet_daily (
  server_id INTEGER NOT NULL,
  day INTEGER NOT NULL,
  rx INTEGER NOT NULL CHECK(rx BETWEEN 0 AND 72057594037927935),
  tx INTEGER NOT NULL CHECK(tx BETWEEN 0 AND 72057594037927935),
  PRIMARY KEY(server_id, day)
);
`

type FleetSettings struct {
	Location  string   `json:"location"`
	Latitude  *float64 `json:"latitude"`
	Longitude *float64 `json:"longitude"`
	QuotaGiB  int64    `json:"quota_gib"`
	ResetDay  int      `json:"reset_day"`
	Mode      string   `json:"mode"`
	Threshold int      `json:"threshold"`
}

func (f FleetSettings) ValidLocation() bool {
	if len([]rune(f.Location)) > 80 || strings.ContainsFunc(f.Location, unicode.IsControl) {
		return false
	}
	if f.Latitude == nil || f.Longitude == nil {
		return f.Latitude == nil && f.Longitude == nil
	}
	return math.Abs(*f.Latitude) <= 90 && math.Abs(*f.Longitude) <= 180
}

func (f FleetSettings) Valid() bool {
	return f.ValidLocation() && f.QuotaGiB >= 0 && f.QuotaGiB <= 1000000 && f.ResetDay >= 1 && f.ResetDay <= 31 &&
		f.Threshold >= 0 && f.Threshold <= 100 && (f.Mode == "total" || f.Mode == "upload" || f.Mode == "download" || f.Mode == "max")
}

func (f FleetSettings) save(tx *sql.Tx, id int64) error {
	_, err := tx.Exec(`INSERT INTO fleet_settings(server_id, location, latitude, longitude, quota_gib, reset_day, mode, threshold)
	VALUES(?,?,?,?,?,?,?,?)
	ON CONFLICT(server_id) DO UPDATE SET location=excluded.location, latitude=excluded.latitude, longitude=excluded.longitude,
		quota_gib=excluded.quota_gib, reset_day=excluded.reset_day, mode=excluded.mode, threshold=excluded.threshold`,
		id, f.Location, f.Latitude, f.Longitude, f.QuotaGiB, f.ResetDay, f.Mode, f.Threshold)
	return err
}

const utcDay int64 = 86400

// RecordFleetSample is called at the historical sample cadence. Source data
// are cumulative counters, not rates. Missing /proc data can produce two
// zeroes; ignoring that point avoids billing the entire uptime on recovery.
func (s *Store) RecordFleetSample(id int64, sample monitor.Sample) error {
	if sample.At <= 0 || sample.RxBytes == 0 && sample.TxBytes == 0 ||
		sample.RxBytes > math.MaxInt64 || sample.TxBytes > math.MaxInt64 || sample.Uptime > math.MaxInt64 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var at, rx, up, uptime int64
	err = tx.QueryRow(`SELECT coalesce(f.last_at,0),coalesce(f.last_rx,0),coalesce(f.last_tx,0),coalesce(f.last_uptime,0)
		FROM servers s LEFT JOIN fleet_settings f ON f.server_id=s.id WHERE s.id=?`, id).Scan(&at, &rx, &up, &uptime)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if at >= sample.At {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO fleet_settings(server_id, tracked_from, last_at,last_rx,last_tx,last_uptime)
		VALUES(?,?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET
		tracked_from=CASE WHEN tracked_from=0 THEN excluded.tracked_from ELSE tracked_from END,
		last_at=excluded.last_at,last_rx=excluded.last_rx,last_tx=excluded.last_tx,last_uptime=excluded.last_uptime`,
		id, sample.At, sample.At, sample.RxBytes, sample.TxBytes, sample.Uptime)
	if err != nil {
		return err
	}

	day := sample.At / utcDay * utcDay
	if at < day {
		// Current and previous billing cycles each contain at most 31 days.
		if _, err = tx.Exec("DELETE FROM fleet_daily WHERE server_id=? AND day<?", id, day-62*utcDay); err != nil {
			return err
		}
	}
	// A reboot or replacement host starts a new baseline. Counters can
	// also fall independently on interface changes, so clamp each delta.
	if at <= 0 || uptime > 0 && int64(sample.Uptime) < uptime {
		return tx.Commit()
	}
	rx = max(0, int64(sample.RxBytes)-rx)
	up = max(0, int64(sample.TxBytes)-up)
	if rx == 0 && up == 0 {
		return tx.Commit()
	}
	// If an interval crosses a UTC day, apportion the measured delta by
	// duration. Keep integer remainders on the last day. Bound the loop
	// even if a disconnected machine returns after several years.
	for start := max(at, day-62*utcDay); start < sample.At; {
		key := start / utcDay * utcDay
		end := min(key+utcDay, sample.At)
		part := func(bytes int64) int64 {
			through := func(t int64) int64 {
				if t == sample.At {
					return bytes
				}
				hi, lo := bits.Mul64(uint64(bytes), uint64(t-at))
				n, _ := bits.Div64(hi, lo, uint64(sample.At-at))
				return int64(n)
			}
			return through(end) - through(start)
		}
		_, err = tx.Exec(`INSERT INTO fleet_daily(server_id,day,rx,tx) VALUES(?,?,?,?)
			ON CONFLICT(server_id,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx`, id, key, part(rx), part(up))
		if err != nil {
			return err
		}
		start = end
	}
	return tx.Commit()
}

type FleetTraffic struct {
	Rx int64 `json:"rx"`
	Tx int64 `json:"tx"`
}

func (t FleetTraffic) Usage(mode string) int64 {
	switch mode {
	case "upload":
		return t.Tx
	case "download":
		return t.Rx
	case "max":
		return max(t.Rx, t.Tx)
	default:
		return t.Rx + t.Tx
	}
}

type FleetSummary struct {
	FleetSettings
	TrackedFrom   int64        `json:"tracked_from"`
	LastAt        int64        `json:"last_at"`
	Start         int64        `json:"start"`
	Next          int64        `json:"next"`
	Current       FleetTraffic `json:"current"`
	Previous      FleetTraffic `json:"previous"`
	Usage         int64        `json:"usage"`
	PreviousUsage int64        `json:"previous_usage"`
	Name          string       `json:"-"`
	ExpiresAt     int64        `json:"-"`
	QuotaNotice   string       `json:"-"`
	ExpiryNotice  string       `json:"-"`
	previousStart int64
}

// Anchor each reset date to the chosen day, clamping to month end in short
// months. Do not use AddDate on e.g. January 31, which skips February.
func (f *FleetSummary) setCycle(now time.Time) {
	t := now.UTC()
	boundary := func(off int) int64 {
		end := time.Date(t.Year(), t.Month()+time.Month(off)+1, 0, 0, 0, 0, 0, time.UTC)
		return end.AddDate(0, 0, min(0, f.ResetDay-end.Day())).Unix()
	}
	month := 0
	if t.Unix() < boundary(0) {
		month--
	}
	f.previousStart, f.Start, f.Next = boundary(month-1), boundary(month), boundary(month+1)
}

func (s *Store) FleetSummaries(now time.Time) (map[int64]*FleetSummary, error) {
	rows, err := s.db.Query(`SELECT s.id, s.name, coalesce(m.expires_at,0),
		coalesce(f.location,''), f.latitude, f.longitude, coalesce(f.quota_gib,0), coalesce(f.reset_day,1),
		coalesce(f.mode,'total'), coalesce(f.threshold,80), coalesce(f.tracked_from,0), coalesce(f.last_at,0),
		coalesce(f.quota_notice,''), coalesce(f.expiry_notice,'')
		FROM servers s LEFT JOIN server_meta m ON m.server_id=s.id LEFT JOIN fleet_settings f ON f.server_id=s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]*FleetSummary)
	for rows.Next() {
		var id int64
		var f FleetSummary
		if err := rows.Scan(&id, &f.Name, &f.ExpiresAt, &f.Location, &f.Latitude, &f.Longitude, &f.QuotaGiB, &f.ResetDay,
			&f.Mode, &f.Threshold, &f.TrackedFrom, &f.LastAt, &f.QuotaNotice, &f.ExpiryNotice); err != nil {
			return nil, err
		}
		f.setCycle(now)
		out[id] = &f
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	daily, err := s.db.Query(`SELECT server_id, day, rx, tx FROM fleet_daily WHERE day BETWEEN ? AND ?`, now.Unix()-62*utcDay, now.Unix())
	if err != nil {
		return nil, err
	}
	defer daily.Close()
	for daily.Next() {
		var id, day, rx, tx int64
		if err := daily.Scan(&id, &day, &rx, &tx); err != nil {
			return nil, err
		}
		f := out[id]
		if f == nil || day < f.previousStart {
			continue
		}
		total := &f.Current
		if day < f.Start {
			total = &f.Previous
		}
		total.Rx += rx
		total.Tx += tx
	}
	for _, f := range out {
		f.Usage = f.Current.Usage(f.Mode)
		f.PreviousUsage = f.Previous.Usage(f.Mode)
	}
	return out, daily.Err()
}

// Claim before sending, once per billing period or renewal milestone. An
// offline VPS with an expiry but no samples has no fleet_settings row yet.
func (s *Store) ClaimFleetNotice(id int64, quota, expiry string) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO fleet_settings(server_id,quota_notice,expiry_notice)
		SELECT id,?,? FROM servers WHERE id=?
		ON CONFLICT(server_id) DO UPDATE SET quota_notice=excluded.quota_notice,expiry_notice=excluded.expiry_notice
		WHERE quota_notice<>excluded.quota_notice OR expiry_notice<>excluded.expiry_notice`, quota, expiry, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
