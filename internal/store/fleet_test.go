package store

import (
	"path/filepath"
	"testing"
	"time"

	"mmpanel/internal/monitor"
)

func TestFleetLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet.db")
	open := func() *Store {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.DB().Close() })
		return s
	}
	s := open()
	srv, err := s.CreateServer("fleet", "")
	if err != nil {
		t.Fatal(err)
	}
	id := srv.ID
	start := time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC)
	add := func(sec int64, rx, tx, up uint64) {
		t.Helper()
		sample := monitor.Sample{At: start.Unix() + sec, RxBytes: rx, TxBytes: tx, Uptime: up}
		if err := s.RecordFleetSample(id, sample); err != nil {
			t.Fatal(err)
		}
	}
	get := func(sec int64) *FleetSummary {
		t.Helper()
		all, err := s.FleetSummaries(time.Unix(start.Unix()+sec, 0))
		if err != nil || all[id] == nil {
			t.Fatalf("bad summary %v, %v", all, err)
		}
		return all[id]
	}

	// Never bill pre-existing traffic, including on controller restart.
	add(-30, 10000, 20000, 300)
	if f := get(-30); f.Usage != 0 || f.Threshold != 80 || f.ResetDay != 1 {
		t.Fatal(f)
	}
	if err := s.DB().Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	add(30, 10020, 20040, 360)
	add(30, 10021, 20040, 360)
	add(4, 10000, 20000, 300)
	add(40, 0, 0, 370)
	add(90, 10030, 20050, 420)
	if f := get(90); f.Usage != 80 {
		t.Fatal(f)
	}
	// Reset one direction, then the entire host. A reboot can have higher
	// counters than the previous machine even if its uptime is lower.
	add(150, 4, 20055, 480)
	add(210, 50000, 80000, 1)
	add(270, 50008, 80002, 61)
	if f := get(270); f.Current != (FleetTraffic{38, 57}) {
		t.Fatal(f)
	}

	f := &FleetSettings{QuotaGiB: 20, ResetDay: 31, Threshold: 80, Mode: "upload"}
	if err := s.SaveFleet(id, ServerMeta{Group: "test"}, f); err != nil {
		t.Fatal(err)
	}
	x := get(270)
	if x.Start != start.Unix() || x.Next != start.AddDate(0, 1, 2).Unix() || x.Usage != 37 || x.PreviousUsage != 20 || x.TrackedFrom != start.Unix()-30 {
		t.Fatal(x)
	}
	if err := s.SaveServerMeta(id, ServerMeta{Group: "old-client"}); err != nil {
		t.Fatal(err)
	}
	if get(270).ResetDay != 31 {
		t.Fatal("old client erased cycle")
	}
	f.ResetDay = 32
	if err := s.SaveFleet(id, ServerMeta{Group: "rollback"}, f); err == nil {
		t.Fatal("expected constraint failure")
	}
	if meta, err := s.ListServerMeta(); err != nil || meta[id].Group != "old-client" {
		t.Fatal(meta, err)
	}
	f.ResetDay = 1
	for mode, want := range map[string]int64{"total": 95, "upload": 57, "download": 38, "max": 57} {
		f.Mode = mode
		if err := s.SaveFleet(id, ServerMeta{}, f); err != nil {
			t.Fatal(err)
		}
		if v := get(270).Usage; v != want {
			t.Fatal(mode, v)
		}
	}
	add(100*utcDay, 60000, 100000, 100*86400)
	var n int
	if err := s.DB().QueryRow("SELECT count(*) FROM fleet_daily").Scan(&n); err != nil || n > 63 || n < 1 {
		t.Fatal(n, err)
	}
	if err := s.DeleteServer(id); err != nil {
		t.Fatal(err)
	}
	add(101*utcDay, 70000, 80000, 20000)
	if err := s.DB().QueryRow("SELECT (SELECT count(*) FROM fleet_settings)+(SELECT count(*) FROM fleet_daily)").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestFleetMonthEnd(t *testing.T) {
	f := FleetSummary{FleetSettings: FleetSettings{ResetDay: 31}}
	for now, want := range map[string][2]string{
		"2025-02-27": {"2025-01-31", "2025-02-28"},
		"2025-02-28": {"2025-02-28", "2025-03-31"},
		"2026-01-01": {"2025-12-31", "2026-01-31"},
	} {
		when, _ := time.Parse("2006-01-02", now)
		f.setCycle(when.In(time.FixedZone("west", -7*3600)))
		if time.Unix(f.Start, 0).UTC().Format(time.DateOnly) != want[0] || time.Unix(f.Next, 0).UTC().Format(time.DateOnly) != want[1] {
			t.Fatal(now, f)
		}
	}
}
