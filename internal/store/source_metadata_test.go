package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSourceMetadataTransactionBackupAndDelete(t *testing.T) {
	s, path := restoreStore(t)
	x := SubscriptionSource{Name: "Test", Enabled: true, URL: "https://feed.example.org/private-token"}
	x.Policy = SourcePolicy{Include: []string{"US"}}
	x.Usage = &SourceUsage{Expire: 2000000000, CollectedAt: 100}
	x.Alerts = SourceAlerts{ExpireDays: 5}
	original := SourceNode{Name: "US", Link: "trojan://private-link@one.example.org:443#US", Fingerprint: "old"}
	mustRestore(t, s.SaveSource(&x, []SourceNode{original}))
	rev := x.Revision
	bad := x
	bad.Policy = SourcePolicy{}
	bad.Changes = SourceChanges{Updated: 1}
	if s.SaveSource(&bad, []SourceNode{original, original}) == nil {
		t.Fatal("duplicate link accepted")
	}
	if _, err := s.SourceArchive(x.ID, rev); !errors.Is(err, ErrSourceChanged) {
		t.Fatal("failed update left an archive")
	}
	x.Changes = SourceChanges{Added: 1, Removed: 1}
	mustRestore(t, s.SaveSource(&x, []SourceNode{{Name: "JP", Link: "trojan://private-new@two.example.org:443#JP", Fingerprint: "new"}}))
	if len(x.History) != 1 || x.History[0].Revision != rev || x.Revision == rev {
		t.Fatal("expected an archived previous version")
	}
	payload := restoreFixture(t, s, "")
	mustRestore(t, s.DeleteSource(x.ID))
	if _, err := s.SourceArchive(x.ID, rev); !errors.Is(err, ErrSourceChanged) {
		t.Fatal("archive survived deletion")
	}
	var remaining int
	mustRestore(t, s.db.QueryRow("SELECT count(*) FROM settings WHERE key GLOB 'source_meta:*' OR key GLOB 'source_history:*'").Scan(&remaining))
	if remaining != 0 {
		t.Fatal("source metadata was not removed")
	}
	stageAndConfirm(t, s, path, payload)
	mustRestore(t, s.ApplyPendingRestore(path))
	y, err := s.GetSource(x.ID)
	if err != nil || y == nil || y.Usage == nil || y.Usage.Expire != 2000000000 || len(y.Policy.Include) != 1 || len(y.History) != 1 || y.Alerts.ExpireDays != 5 {
		t.Fatal("incomplete metadata roundtrip")
	}
	public, _ := json.Marshal(y)
	if strings.Contains(string(public), "private-") {
		t.Fatal("URL or old links in summary")
	}
	h, err := s.SourceArchive(x.ID, rev)
	if err != nil || len(h) != 1 || h[0].Link != original.Link {
		t.Fatal("archive missing after backup restore")
	}
	mustRestore(t, s.SetSetting(sourceArchiveKey(x.ID, rev), "invalid"))
	if _, err := s.SourceArchive(x.ID, rev); !errors.Is(err, ErrSourceChanged) {
		t.Fatal("corrupt archive accepted")
	}
}

func TestSourceWithoutMetadataUsesOriginalDefaults(t *testing.T) {
	s, _ := restoreStore(t)
	_, err := s.db.Exec("INSERT INTO subscription_sources(name,url) VALUES('Demo','https://feed.example.org')")
	mustRestore(t, err)
	rows, err := s.ListSources()
	if err != nil || len(rows) != 1 || rows[0].Usage != nil || rows[0].Revision != "" || len(rows[0].History) > 0 {
		t.Fatal("legacy source metadata defaults")
	}
}
