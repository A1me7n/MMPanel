package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestOldSubscriptionMigration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE subscriptions (id INTEGER PRIMARY KEY,name TEXT,token TEXT UNIQUE,inbound_ids TEXT,traffic_limit INTEGER,expire_at INTEGER,used INTEGER,created_at INTEGER);
 INSERT INTO subscriptions VALUES(1,'Legacy','old-token','[1]',100,0,25,10)`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 {
		s, err := Open(file)
		if err != nil {
			t.Fatal(err)
		}
		old, err := s.SubByToken("old-token")
		if err != nil || old == nil || old.DeployedOnly || old.TemplateID != 0 || old.TrafficLimit != 100 || old.Used != 25 || old.InboundIDs != "[1]" || old.ImportsOnly || old.ImportIDs != "[]" {
			t.Fatal("legacy settings changed")
		}
		s.DB().Close()
	}
}
