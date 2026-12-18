package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"mmpanel/internal/monitor"
)

// Use a real WebSocket to cover the transition from authenticated socket to
// registered monitor and make sure a later hello cannot change its privileges.
func TestMonitorHandshake(t *testing.T) {
	client := newTestClient(t)
	server, err := client.app.st.CreateServer("preview", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	client.login()
	ts := httptest.NewServer(client.app)
	defer ts.Close()
	endpoint := "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws"
	conn, _, err := websocket.DefaultDialer.Dial(endpoint, http.Header{"Authorization": {"Bearer " + server.Token}})
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the handler to exit before the temporary DB is closed.
	defer func() {
		conn.Close()
		deadline := time.Now().Add(2 * time.Second)
		for client.app.hub.Get(server.ID) != nil && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if client.app.hub.Get(server.ID) != nil {
		t.Fatal("published before hello")
	}
	send := func(m msgIn) {
		t.Helper()
		if err := conn.WriteJSON(m); err != nil {
			t.Fatal(err)
		}
	}
	send(msgIn{Type: "hello", Version: "test", MonitorOnly: true})
	send(msgIn{Type: "hello", MonitorOnly: false})
	send(msgIn{Type: "metrics", Sample: &monitor.Sample{CPU: 12.5, Cores: 2}})
	ack := make(chan error, 1)
	conn.SetPingHandler(func(payload string) error {
		err := conn.WriteControl(websocket.PongMessage, []byte(payload), time.Now().Add(time.Second))
		ack <- err
		return err
	})
	go func() { _, _, _ = conn.ReadMessage() }()
	select {
	case err := <-ack:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for ping")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rec := client.request("GET", "/api/monitor", nil, 200)
		var result struct{ Data []nodeStatus }
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Data) != 1 {
			t.Fatal("missing node")
		}
		n := result.Data[0]
		if !n.MonitorOnly || n.Latest == nil || n.Latest.CPU != 12.5 {
			t.Fatalf("unexpected state: %+v", n)
		}
		// On loopback the ping/pong can finish within one system clock tick.
		if n.RTT != nil && *n.RTT >= 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no RTT recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := client.app.hub.Get(server.ID).write(msgOut{Type: "status"}); err == nil {
		t.Fatal("unexpected write on read-only session")
	}
	meta, err := client.app.st.ListServerMeta()
	if err != nil || !meta[server.ID].LastMonitorOnly {
		t.Fatal("lost last observed monitor-only mode")
	}
}
