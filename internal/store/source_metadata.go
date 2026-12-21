package store

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Optional extensions live in settings so existing backups and installations
// can continue to use the original subscription_sources schema.
type SourceMetadata struct {
	Policy       SourcePolicy    `json:"policy"`
	Usage        *SourceUsage    `json:"usage,omitempty"`
	Alerts       SourceAlerts    `json:"alerts"`
	Notified     SourceNotice    `json:"notified,omitempty"`
	Revision     string          `json:"revision,omitempty"`
	SnapshotAt   int64           `json:"snapshot_at,omitempty"`
	RestoredFrom int64           `json:"restored_from,omitempty"`
	Changes      SourceChanges   `json:"changes"`
	History      []SourceVersion `json:"history,omitempty"`
}

type SourcePolicy struct {
	Include    []string `json:"include,omitempty"`
	Exclude    []string `json:"exclude,omitempty"`
	Regions    []string `json:"regions,omitempty"`
	Protocols  []string `json:"protocols,omitempty"`
	Replace    string   `json:"replace,omitempty"`
	With       string   `json:"with,omitempty"`
	Prefix     string   `json:"prefix,omitempty"`
	Suffix     string   `json:"suffix,omitempty"`
	Group      string   `json:"group,omitempty"`
	Sort       string   `json:"sort,omitempty"`
	DedupeName bool     `json:"dedupe_name,omitempty"`
}

type SourceUsage struct {
	Upload      *int64 `json:"upload,omitempty"`
	Download    *int64 `json:"download,omitempty"`
	Used        *int64 `json:"used,omitempty"`
	Total       *int64 `json:"total,omitempty"`
	Remaining   *int64 `json:"remaining,omitempty"`
	Expire      int64  `json:"expire,omitempty"`
	CollectedAt int64  `json:"collected_at"`
}

type SourceAlerts struct {
	ExpireDays  int `json:"expire_days"`
	UsedPercent int `json:"used_percent"`
}

type SourceNotice struct {
	Expiry    int64 `json:"expiry,omitempty"`
	Expired   bool  `json:"expired,omitempty"`
	Quota     bool  `json:"quota,omitempty"`
	Exhausted bool  `json:"exhausted,omitempty"`
}

type SourceChanges struct {
	Added     int  `json:"added"`
	Removed   int  `json:"removed"`
	Updated   int  `json:"updated"`
	Reordered bool `json:"reordered"`
}

type SourceVersion struct {
	Revision string `json:"revision"`
	At       int64  `json:"at"`
	Count    int    `json:"count"`
	Skipped  int    `json:"skipped"`
}

// Only metadata above is sent to the UI. Actual credentials are archived
// separately, and their enabled flags are read inside the swap transaction.
type ArchivedSourceNode struct {
	Link     string
	Disabled bool
}

func sourceArchiveKey(id int64, revision string) string {
	return fmt.Sprintf("source_history:%d:%s", id, revision)
}

func deleteSourceMetadata(tx *sql.Tx, id int64) error {
	_, err := tx.Exec("DELETE FROM settings WHERE key=? OR key GLOB ?", fmt.Sprintf("source_meta:%d", id), sourceArchiveKey(id, "*"))
	return err
}

func archiveSource(tx *sql.Tx, id int64, v SourceVersion) (SourceVersion, error) {
	rows, err := tx.Query("SELECT link,enabled FROM imported_nodes WHERE source_id=? ORDER BY source_pos,id", id)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	var nodes []ArchivedSourceNode
	for rows.Next() {
		var n ArchivedSourceNode
		var enabled bool
		if err := rows.Scan(&n.Link, &enabled); err != nil {
			return v, err
		}
		n.Disabled = !enabled
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return v, err
	}
	if len(nodes) == 0 {
		return v, nil
	}
	if v.Revision == "" {
		v.Revision = randHex(12)
	}
	v.Count = len(nodes)
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if err := json.NewEncoder(w).Encode(nodes); err != nil {
		return v, err
	}
	if err := w.Close(); err != nil {
		return v, err
	}
	_, err = tx.Exec("INSERT INTO settings(key,value) VALUES(?,?)", sourceArchiveKey(id, v.Revision), base64.StdEncoding.EncodeToString(b.Bytes()))
	return v, err
}

func (s *Store) SourceArchive(id int64, revision string) ([]ArchivedSourceNode, error) {
	raw, err := s.ReadSetting(sourceArchiveKey(id, revision))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 24<<20 {
		return nil, ErrSourceChanged
	}
	r, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, bytes.NewBufferString(raw)))
	if err != nil {
		return nil, ErrSourceChanged
	}
	defer r.Close()
	// At most 256 8 KiB links, plus JSON escaping overhead.
	const limit = 16 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	var nodes []ArchivedSourceNode
	if err != nil || len(b) > limit || json.Unmarshal(b, &nodes) != nil || len(nodes) == 0 || len(nodes) > 256 {
		return nil, ErrSourceChanged
	}
	return nodes, nil
}

func saveSourceMetadata(tx *sql.Tx, id int64, x *SubscriptionSource, nodes []SourceNode) (SourceMetadata, error) {
	m := x.SourceMetadata
	if nodes != nil {
		prev, err := scanSource(tx.QueryRow(sourceSelect+" WHERE id=?", id))
		if err != nil {
			return m, err
		}
		if prev == nil || prev.Revision != m.Revision {
			return m, ErrSourceChanged
		}
		if prev.URL != x.URL {
			if err := deleteSourceMetadata(tx, id); err != nil {
				return m, err
			}
			m.History = nil
			m.Notified = SourceNotice{}
		} else if prev.Count > 0 && m.Changes != (SourceChanges{}) {
			v := SourceVersion{Revision: prev.Revision, At: prev.SnapshotAt, Skipped: prev.Skipped}
			if v.At == 0 {
				v.At = prev.LastSuccess
			}
			v, err = archiveSource(tx, id, v)
			if err != nil {
				return m, err
			}
			m.History = append([]SourceVersion{v}, prev.History...)
			for len(m.History) > 3 {
				last := len(m.History) - 1
				if _, err := tx.Exec("DELETE FROM settings WHERE key=?", sourceArchiveKey(id, m.History[last].Revision)); err != nil {
					return m, err
				}
				m.History = m.History[:last]
			}
		}
		if m.Revision == "" || prev.URL != x.URL || m.Changes != (SourceChanges{}) {
			m.Revision = randHex(12)
			m.SnapshotAt = time.Now().Unix()
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return m, err
	}
	_, err = tx.Exec("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", fmt.Sprintf("source_meta:%d", id), string(raw))
	return m, err
}
