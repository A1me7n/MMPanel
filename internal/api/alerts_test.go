package api

import (
	"encoding/json"
	"strings"
	"testing"

	"mmpanel/internal/monitor"
)

func TestResourceAlertSettings(t *testing.T) {
	c := newTestClient(t)
	c.login()
	check := func(want [3]int) {
		t.Helper()
		rec := c.request("GET", "/api/settings", nil, 200)
		var data map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		for i, key := range resourceKeys {
			if data[key] != float64(want[i]) {
				t.Fatalf("%s = %v, want %d", key, data[key], want[i])
			}
		}
	}
	check([3]int{})
	c.request("POST", "/api/settings", map[string]int{"alert_cpu": 1, "alert_memory": 85, "alert_disk": 100}, 200)
	check([3]int{1, 85, 100})
	for _, bad := range []any{-1, 101, 5.5, "90"} {
		c.request("POST", "/api/settings", map[string]any{"alert_cpu": 88, "alert_disk": bad, "tg_chat_id": "test"}, 400)
	}
	check([3]int{1, 85, 100})
	if c.app.st.GetSetting("tg_chat_id") != "" {
		t.Fatal("invalid settings caused a partial write")
	}
	c.request("POST", "/api/settings", map[string]int{"alert_memory": 0}, 200)
	check([3]int{1, 0, 100})
}

func TestResourceAlertTransitions(t *testing.T) {
	a := newTestClient(t).app
	server, err := a.st.CreateServer("edge", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	conn := &agentConn{srvID: server.ID, monitorOnly: true}
	a.hub.Set(conn)
	var states resourceStates
	now := int64(1000)
	high := monitor.Sample{CPU: 80, MemoryUsed: 7, MemoryTotal: 8, DiskUsed: 50, DiskTotal: 50}
	low := monitor.Sample{CPU: 10, MemoryTotal: 8, DiskTotal: 50}
	tick := func(sample monitor.Sample, age int64, expected ...string) {
		t.Helper()
		now += 60
		sample.At = now - age
		conn.samples = append(conn.samples, sample)
		var notices []string
		states, notices = a.checkResourceAlerts(states, now)
		if len(notices) != len(expected) {
			t.Fatalf("got %v, want %v", notices, expected)
		}
		for i, want := range expected {
			if !strings.Contains(notices[i], "edge") || !strings.Contains(notices[i], want) {
				t.Fatalf("got %q, want edge and %q", notices[i], want)
			}
		}
	}
	for range 3 {
		tick(high, 0) // Disabled by default.
	}
	if err := a.st.SetSettings(map[string]string{"alert_cpu": "80", "alert_memory": "85", "alert_disk": "100"}); err != nil {
		t.Fatal(err)
	}
	tick(high, 0)
	tick(high, 0)
	tick(high, 21) // Stale data cannot complete a pending streak.
	tick(high, 20)
	tick(high, 5)
	tick(high, 1, "CPU告警", "内存告警", "磁盘告警")
	tick(high, 0)
	a.hub.Del(server.ID, conn)
	tick(low, 0)
	a.hub.Set(conn)
	for range 3 {
		tick(high, 0) // Reconnection must not duplicate an active alert.
	}
	tick(low, 0)
	tick(low, 0)
	tick(monitor.Sample{}, 0, "CPU恢复") // Missing totals do not imply recovery.
	tick(low, 0)
	tick(low, 0)
	tick(low, 0, "内存恢复", "磁盘恢复")
	tick(low, 0)
	tick(high, 0)
	tick(high, 0)
	if err := a.st.SetSettings(map[string]string{"alert_cpu": "0", "alert_disk": "95"}); err != nil {
		t.Fatal(err)
	}
	tick(high, 0, "内存告警")
	tick(high, 0)
	tick(high, 0, "磁盘告警")
}
