package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/monitor"
	"mmpanel/internal/store"
)

func TestMonitorDashboard(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	server, err := st.CreateServer("edge", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/servers/%d", server.ID)
	c.request("GET", "/api/monitor", nil, 401)
	c.request("GET", base+"/metrics", nil, 401)
	c.request("PUT", base+"/meta", store.ServerMeta{Group: "other"}, 401)
	c.request("GET", base+"/install", nil, 401)
	c.request("GET", "/agent/ws?token=invalid", nil, 401)
	c.login()
	c.request("GET", base+"/metrics?range=1y", nil, 400)
	c.request("GET", "/api/servers/999/metrics", nil, 404)
	c.request("PUT", "/api/servers/999/meta", store.ServerMeta{}, 404)
	c.request("PUT", base+"/meta", store.ServerMeta{ExpiresAt: -1}, 400)
	c.request("PUT", base+"/meta", store.ServerMeta{Group: strings.Repeat("组", 41)}, 400)
	read := func() nodeStatus {
		t.Helper()
		rec := c.request("GET", "/api/monitor", nil, 200)
		if strings.Contains(rec.Body.String(), server.Token) || strings.Contains(rec.Body.String(), `"token"`) {
			t.Fatal("dashboard exposed the server token")
		}
		var result struct{ Data []nodeStatus }
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || len(result.Data) != 1 {
			t.Fatalf("invalid dashboard response: %v", err)
		}
		return result.Data[0]
	}
	if node := read(); node.Online || node.Latest != nil || node.Group != "" {
		t.Fatal("new server should be offline and ungrouped")
	}
	c.request("PUT", base+"/meta", store.ServerMeta{Group: " A ", Note: "note", ExpiresAt: 1893456000}, 200)

	// A legacy agent sends no host metrics. Its connection and Xray status remain usable.
	legacy := &agentConn{srvID: server.ID}
	c.app.hub.Set(legacy)
	st.MarkServer(server.ID, true, "0.1.0", true)
	if node := read(); !node.Online || !node.XrayRunning || node.MonitorOnly || node.Latest != nil || node.Group != "A" || node.Note != "note" || node.ExpiresAt != 1893456000 {
		t.Fatal("unexpected legacy agent or metadata state")
	}
	c.app.hub.Del(server.ID, legacy)

	// No socket is attached. Monitor-only nodes must reject commands before writing.
	agent := &agentConn{srvID: server.ID, monitorOnly: true, pending: make(map[string]chan msgIn)}
	c.app.hub.Set(agent)
	for _, action := range []string{"deploy", "traffic"} {
		resp := c.request("POST", base+"/"+action, nil, 500)
		if !strings.Contains(resp.Body.String(), "仅监控") || len(agent.pending) != 0 {
			t.Fatalf("monitor-only node did not reject %s cleanly", action)
		}
	}
	c.app.acceptSample(agent, monitor.Sample{CPU: 101})
	c.app.acceptSample(agent, monitor.Sample{MemoryUsed: 1})
	if len(agent.samples) != 0 {
		t.Fatal("invalid metrics were accepted")
	}
	past := time.Now().Add(-5 * time.Minute).Unix()
	if err := st.RecordSample(server.ID, monitor.Sample{At: past, CPU: 17}); err != nil {
		t.Fatal(err)
	}
	c.app.acceptSample(agent, monitor.Sample{At: 1, CPU: 40})
	node := read()
	if !node.MonitorOnly || node.XrayRunning || node.Latest == nil || node.Latest.CPU != 40 || node.Latest.At <= past {
		t.Fatal("expected monitor-only metrics with a timestamp from the controller")
	}
	for _, span := range []string{"15m", "1h", "24h", "7d"} {
		rec := c.request("GET", base+"/metrics?range="+span, nil, 200)
		var result struct{ Data []monitor.Sample }
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || len(result.Data) != 2 ||
			result.Data[0].At != past || result.Data[1].At != node.Latest.At {
			t.Fatalf("expected archived and live points without duplicates for %s", span)
		}
	}
	c.app.hub.Del(server.ID, agent)
	if node := read(); node.Online || node.Latest != nil {
		t.Fatal("disconnected node still shows live data")
	}
}
