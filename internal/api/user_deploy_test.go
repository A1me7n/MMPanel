package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mmpanel/internal/store"
)

func TestUserDeployFailures(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	u := &store.User{Name: "alice", UUID: "test-user", Enabled: true}
	if err := st.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/users/%d/deploy", u.ID)
	c.request("POST", path, nil, http.StatusBadRequest)

	// Two inbounds share an offline server. A third belongs to a read-only agent.
	offline, err := st.CreateServer("offline", "offline.example.test")
	if err != nil {
		t.Fatal(err)
	}
	readonly, err := st.CreateServer("readonly", "readonly.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c.app.hub.Set(&agentConn{srvID: readonly.ID, monitorOnly: true, pending: make(map[string]chan msgIn)})
	var ids []int64
	for i, sid := range []int64{offline.ID, offline.ID, readonly.ID} {
		in, err := st.CreateInbound(&store.Inbound{
			ServerID: sid, Name: fmt.Sprintf("entry-%d", i), Protocol: "vless", Port: 8443 + i, Enabled: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, in.ID)
	}
	if err := st.SetUserInbounds(u.ID, ids); err != nil {
		t.Fatal(err)
	}
	rec := c.request("POST", path, nil, http.StatusBadGateway)
	var result struct {
		OK    bool
		Error string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || strings.Count(result.Error, "不在线") != 1 || strings.Count(result.Error, "仅监控") != 1 {
		t.Fatalf("expected one failure per server, got %+v", result)
	}
}
