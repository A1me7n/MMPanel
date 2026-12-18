package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mmpanel/internal/store"
)

// Use a loopback socket and a legacy hello. The fake agent only reads JSON
// and returns controlled receipts. It never runs any service or shell command.
func mockDeploymentAgent(t *testing.T, c *testClient, server *store.Server) *websocket.Conn {
	t.Helper()
	app := httptest.NewServer(c.app)
	t.Cleanup(app.Close)
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(app.URL, "http")+"/agent/ws?token="+server.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	if err := ws.WriteJSON(msgIn{Type: "hello", Version: "0.1.0"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.app.hub.Get(server.ID) == nil {
		if time.Now().After(deadline) {
			t.Fatal("fake agent did not connect")
		}
		time.Sleep(time.Millisecond)
	}
	return ws
}

func TestDeploymentReceipts(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/deployments", nil, 401)
	c.login()
	st := c.app.st
	server, err := st.CreateServer("test", "old.example.test")
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.CreateInbound(&store.Inbound{
		ServerID: server.ID, Name: "first", Protocol: "vless", Port: 1234, Enabled: true,
		Params: `{"uuid":"primary-id","clients":[{"uuid":"legacy-private-id"}]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{Name: "alice", UUID: "private-user-id", Password: "extra-password", Enabled: true}
	if err := st.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserInbounds(u.ID, []int64{in.ID}); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/servers/%d", server.ID)
	state := func(want string) deploymentState {
		t.Helper()
		var result struct{ Data []deploymentState }
		rec := c.request("GET", "/api/deployments", nil, 200)
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || len(result.Data) != 1 {
			t.Fatalf("invalid response: %v", err)
		}
		for _, secret := range []string{server.Token, "primary-id", "private-user-id", "legacy-private-id", "extra-password"} {
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatal("deployment status leaked private data")
			}
		}
		s := result.Data[0]
		if s.Status != want {
			t.Fatalf("got state %+v, want %q", s, want)
		}
		return s
	}
	if _, err := c.app.redeployApplied(server.ID); err == nil {
		t.Fatal("automatic deployment of an unverified draft was not blocked")
	}
	original := state("unverified")
	if original.DraftVersion == "" || len(original.Changes) != 1 || original.Changes[0].Kind != "added" {
		t.Fatal("expected a draft with one enabled inbound")
	}
	preview := c.request("GET", path+"/config", nil, 200)
	var config struct{ Deployment deploymentState }
	if err := json.Unmarshal(preview.Body.Bytes(), &config); err != nil || config.Deployment.DraftVersion != original.DraftVersion {
		t.Fatal("preview did not reflect the draft")
	}
	c.request("POST", path+"/deploy?version=wrong", nil, 409)
	c.request("POST", path+"/deploy?version=", nil, 409)
	c.request("POST", path+"/deploy", nil, 500)
	if d, err := st.GetDeployment(server.ID); err != nil || d != nil {
		t.Fatal("offline deployment produced a successful snapshot")
	}
	if s := state("failed"); len(s.History) != 1 || s.History[0].OK {
		t.Fatal("stale preview should not produce a receipt")
	}
	ws := mockDeploymentAgent(t, c, server)
	start := func(target string) <-chan int {
		req := httptest.NewRequest("POST", target, nil)
		req.AddCookie(c.session)
		response := make(chan int, 1)
		go func() {
			rec := httptest.NewRecorder()
			c.app.ServeHTTP(rec, req)
			response <- rec.Code
		}()
		return response
	}
	receive := func() msgOut {
		t.Helper()
		ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		var apply msgOut
		if err := ws.ReadJSON(&apply); err != nil || apply.Type != "apply" {
			t.Fatalf("missing apply: %v", err)
		}
		return apply
	}
	finish := func(id string, done <-chan int, status int) {
		t.Helper()
		if err := ws.WriteJSON(msgIn{ID: id, Type: "result", OK: status == 200, Msg: "xray 配置校验失败: extra-password"}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-done:
			if got != status {
				t.Fatalf("got deployment status %d, want %d", got, status)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("receipt timed out")
		}
	}
	done := start(path + "/deploy?version=" + original.DraftVersion)
	apply := receive()
	raw, _ := json.Marshal(apply.Config)
	if !strings.Contains(string(raw), "private-user-id") || !strings.Contains(string(raw), `"port":1234`) {
		t.Fatal("submitted payload did not contain the reviewed user and port")
	}
	in.Port = 5678
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateServer(server.ID, server.Name, "new.example.test"); err != nil {
		t.Fatal(err)
	}
	state("deploying")
	// A queued deployment must recheck its reviewed version after the lock.
	queued := start(path + "/deploy?version=" + original.DraftVersion)
	select {
	case <-queued:
		t.Fatal("second deployment did not wait for the running deployment")
	case <-time.After(30 * time.Millisecond):
	}
	finish(apply.ID, done, 200)
	select {
	case status := <-queued:
		if status != 409 {
			t.Fatalf("queued stale version returned %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued stale deployment did not finish")
	}
	pending := state("pending")
	if pending.AppliedAt == 0 || pending.AppliedVersion != original.DraftVersion || pending.DraftVersion == pending.AppliedVersion ||
		len(pending.Changes) != 1 || pending.Changes[0].Kind != "changed" {
		t.Fatal("draft edits during deployment were incorrectly acknowledged")
	}
	details := strings.Join(pending.Changes[0].Details, " ")
	if !strings.Contains(details, "1234 → 5678") || !strings.Contains(details, "服务器地址") {
		t.Fatal("incomplete deployment diff")
	}
	if _, err := c.app.redeployApplied(server.ID); err == nil {
		t.Fatal("background job published a pending draft")
	}
	done = start(path + "/deploy?version=" + pending.DraftVersion)
	finish(receive().ID, done, 500)
	failed := state("failed")
	if failed.Error == "" || failed.AppliedVersion != original.DraftVersion || len(failed.History) != 3 {
		t.Fatal("failed deployment lost the last acknowledged state")
	}
	saved, err := st.GetDeployment(server.ID)
	if err != nil || saved == nil || saved.Address != server.Address || len(saved.Inbounds) != 1 || saved.Inbounds[0].Port != 1234 {
		t.Fatal("saved inbound/address do not match the successful request")
	}
	raw, _ = json.Marshal(saved)
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "extra-password") {
		t.Fatal("snapshot contains extra client credentials")
	}
	done = start(fmt.Sprintf("/api/inbounds/%d/deploy", in.ID))
	finish(receive().ID, done, 200)
	if synced := state("synced"); synced.AppliedVersion != pending.DraftVersion || len(synced.Changes) != 0 {
		t.Fatal("deployment via inbound endpoint did not publish the draft")
	}
	if err := st.AddInboundTraffic(server.ID, in.Name, 100, 200); err != nil {
		t.Fatal(err)
	}
	state("synced")
	// Inline legacy clients are omitted from snapshots but an edit to them
	// still requires manual review before an automatic renewal may run.
	originalParams := in.Params
	in.Params = strings.ReplaceAll(in.Params, "legacy-private-id", "changed-private-id")
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	if _, err := c.app.redeployApplied(server.ID); err == nil {
		t.Fatal("background job published an unreviewed inline client")
	}
	in.Params = originalParams
	in.Enabled = false
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	if disabled := state("pending"); len(disabled.Changes) != 1 || disabled.Changes[0].Kind != "removed" {
		t.Fatal("disabled inbound missing from removals")
	}
}

func TestDeploymentDependencies(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	server, err := st.CreateServer("edge", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.CreateInbound(&store.Inbound{
		ServerID: server.ID, Name: "test", Port: 8443, Protocol: "hysteria2", Core: "sing-box",
		Enabled: true, Security: "tls", Params: `{"cert_name":"site","password":"primary"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := func() *deploymentPlan {
		t.Helper()
		out, err := c.app.serverConfig(server.ID)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if p := plan(); p.blocked == "" || !c.app.deploymentState(p).Blocked {
		t.Fatal("missing referenced certificate did not prevent deployment")
	}
	first, key := localCertPair(t, "other.example.test", time.Hour)
	cert := &store.Cert{Name: "site", CertPEM: first, KeyPEM: key}
	if err := st.UpsertCert(cert); err != nil {
		t.Fatal(err)
	}
	if plan().blocked == "" {
		t.Fatal("certificate for wrong server name accepted")
	}
	first, key = localCertPair(t, server.Address, time.Hour)
	cert.CertPEM, cert.KeyPEM = first, key
	if err := st.UpsertCert(cert); err != nil {
		t.Fatal(err)
	}
	before := plan()
	cert.CertPEM, cert.KeyPEM = localCertPair(t, server.Address, time.Hour)
	if err := st.UpsertCert(cert); err != nil {
		t.Fatal(err)
	}
	after := plan()
	if before.snapshot.Version == after.snapshot.Version || len(before.files) != 2 ||
		before.files[0].Content != strings.TrimSpace(first) || after.files[0].Content != strings.TrimSpace(cert.CertPEM) {
		t.Fatal("certificate changes did not produce independent plans")
	}
	d := after.snapshot
	d.AppliedAt = 100
	if err := st.RecordDeployment(server.ID, store.DeploymentReceipt{At: 100, OK: true, Version: d.Version}, &d); err != nil {
		t.Fatal(err)
	}
	saved, _ := json.Marshal(d)
	if strings.Contains(string(saved), cert.KeyPEM) || strings.Contains(string(saved), cert.CertPEM) {
		t.Fatal("certificate files entered the persistent snapshot")
	}
	if err := st.DeleteInbound(in.ID); err != nil {
		t.Fatal(err)
	}
	empty := plan()
	list, ok := empty.singbox["inbounds"].([]any)
	if !ok || len(list) != 0 || len(empty.files) != 0 {
		t.Fatal("removing the last sing-box inbound should send an explicit empty configuration")
	}
}
