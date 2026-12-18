package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"mmpanel/internal/monitor"
)

func TestMonitorHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	open := func() *Store {
		t.Helper()
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.DB().Close() })
		if _, err := st.DB().Exec("PRAGMA synchronous=OFF"); err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	server, err := st.CreateServer("first", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	id := server.ID
	meta := ServerMeta{Group: "A", Note: "测试", ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
	if err := st.SaveServerMeta(id, meta); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Minute).Unix()
	// Simulate an offline server with an old entry awaiting global retention cleanup.
	old := now - 8*86400
	if _, err := st.DB().Exec("INSERT INTO monitor_samples VALUES (99, ?, ?, '{}')", old/60, old); err != nil {
		t.Fatal(err)
	}
	original := monitor.Sample{At: now - 36000, CPU: 25.5, MemoryUsed: 1 << 32, OS: "Linux"}
	record := func(sample monitor.Sample) {
		t.Helper()
		if err := st.RecordSample(id, sample); err != nil {
			t.Fatal(err)
		}
	}
	history := func(since int64) []monitor.Sample {
		t.Helper()
		samples, err := st.SampleHistory(id, since)
		if err != nil {
			t.Fatal(err)
		}
		return samples
	}
	record(original)
	record(monitor.Sample{At: original.At + 1, CPU: 40})
	record(monitor.Sample{At: old})
	var count int
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM monitor_samples").Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one retained sample, got %d (%v)", count, err)
	}
	if err := st.DB().Close(); err != nil {
		t.Fatal(err)
	}
	st = open()
	record(monitor.Sample{At: original.At + 15, CPU: 45})
	if got := history(0); !slices.Equal(got, []monitor.Sample{original}) {
		t.Fatalf("first sample did not survive restart: %+v", got)
	}
	if got := history(original.At + 1); len(got) != 0 {
		t.Fatal("since filter ignored seconds within a minute")
	}
	if metadata, err := st.ListServerMeta(); err != nil || metadata[id] != meta {
		t.Fatal("server metadata did not survive restart")
	}
	if err := st.SaveServerMeta(id, ServerMeta{Group: "B"}); err != nil {
		t.Fatal(err)
	}
	if metadata, err := st.ListServerMeta(); err != nil || metadata[id] != (ServerMeta{Group: "B"}) {
		t.Fatal("metadata was not replaced")
	}
	for i := 1; i <= 600; i++ {
		record(monitor.Sample{At: original.At + 60*int64(i), RxRate: uint64(i)})
	}
	points := history(0)
	if len(points) != 500 || points[499].At != now || points[499].RxRate != 600 {
		t.Fatal("downsampling did not retain the latest sample")
	}
	for i := 1; i < len(points); i++ {
		if points[i].At <= points[i-1].At {
			t.Fatal("expected strictly ascending history")
		}
	}
	if err := st.DeleteServer(id); err != nil {
		t.Fatal(err)
	}
	record(monitor.Sample{At: now})
	if len(history(0)) != 0 {
		t.Fatal("late report resurrected a deleted server")
	}
	if err := st.SaveServerMeta(id, meta); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("updating a missing server: %v", err)
	}
	if entries, err := st.ListServerMeta(); err != nil || len(entries) != 0 {
		t.Fatal("orphaned metadata found")
	}
}
