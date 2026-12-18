package store

import (
	"testing"
)

func TestSourceAtomicReplacementAndRestore(t *testing.T) {
	s, path := restoreStore(t)
	x := SubscriptionSource{Name: "Provider", URL: "https://feed.example.org/demo", Enabled: true, IntervalHours: 24}
	links := []SourceNode{{Name: "Sample", Link: "trojan://demo@node.example.org:443", Fingerprint: "first"}}
	mustRestore(t, s.SaveSource(&x, links))
	original, err := s.SourceImports(x.ID)
	if err != nil || len(original) != 1 {
		t.Fatal("missing initial snapshot")
	}
	changed := x
	changed.Name = "failed"
	duplicate := []SourceNode{{Name: "new", Link: "bad", Fingerprint: "dup"}, {Name: "other", Link: "other", Fingerprint: "dup"}}
	if s.SaveSource(&changed, duplicate) == nil {
		t.Fatal("duplicate accepted")
	}
	current, err := s.GetSource(x.ID)
	if err != nil || current.Name != x.Name || current.Count != 1 {
		t.Fatal("partial source update")
	}
	rows, err := s.SourceImports(x.ID)
	if err != nil || len(rows) != 1 || rows[0] != original[0] {
		t.Fatal("partial node replacement")
	}
	payload := restoreFixture(t, s, "")
	mustRestore(t, s.DeleteSource(x.ID))
	plan := stageAndConfirm(t, s, path, payload)
	if plan.Counts["subscription_sources"] != 1 || plan.Counts["imported_nodes"] != 1 {
		t.Fatal("missing source counts")
	}
	mustRestore(t, s.ApplyPendingRestore(path))
	rows, err = s.SourceImports(x.ID)
	if err != nil || len(rows) != 1 || rows[0] != original[0] {
		t.Fatal("restore lost upstream selection")
	}
}
