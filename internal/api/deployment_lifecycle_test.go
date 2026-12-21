package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"mmpanel/internal/store"
)

func connectTaskAgent(t *testing.T, c *testClient, s *store.Server, last *AgentDeploymentResult) *websocket.Conn {
	t.Helper()
	host := httptest.NewServer(c.app)
	t.Cleanup(host.Close)
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(host.URL, "http")+"/agent/ws?token="+s.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	prev := c.app.hub.Get(s.ID)
	if err := ws.WriteJSON(msgIn{Type: "hello", Version: "test", CanPreflight: true, LastTask: last}); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		if current := c.app.hub.Get(s.ID); current != nil && current != prev {
			return ws
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("connection not registered")
	return nil
}

func TestDeploymentCheckAndReconnect(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	s, err := st.CreateServer("mock", "local.example.test")
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Name: "node", Protocol: "vless", Port: 7000, Enabled: true, Params: `{"uuid":"current-secret"}`})
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/servers/%d/", s.ID)
	for _, op := range []string{"deployment-check", "deployment-task", "deployment-restore"} {
		c.request("POST", base+op, nil, 401)
	}
	c.login()
	plan, err := c.app.serverConfig(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	version := plan.snapshot.Version
	body := map[string]string{"version": version}
	c.request("POST", base+"deployment-check", map[string]string{"version": "wrong"}, 409)
	ws := connectTaskAgent(t, c, s, nil)
	// Both explicit review and actual deployment must preflight, and the
	// review RPC must never carry rendered configuration or credentials.
	requests := make(chan msgOut, 1)
	go func() {
		defer close(requests)
		for i := 0; i < 2; i++ {
			var check msgOut
			ws.SetReadDeadline(time.Now().Add(10 * time.Second))
			if ws.ReadJSON(&check) != nil || check.Type != "deployment-check" || check.Config != nil || check.Preflight == nil ||
				len(check.Preflight.Ports) != 1 || check.Preflight.Ports[0] != (DiagnosticPort{Network: "tcp", Port: 7000}) {
				ws.Close()
				return
			}
			report := &PreflightReport{OS: "linux", Arch: "amd64", Components: map[string]DeploymentComponent{"xray": {Installed: true, Version: "25.3.6"}}, Listeners: []string{"free"}}
			if ws.WriteJSON(msgIn{Type: "result", ID: check.ID, OK: true, Preflight: report}) != nil {
				return
			}
		}
		var apply msgOut
		if ws.ReadJSON(&apply) == nil {
			requests <- apply
		}
		ws.Close()
	}()
	res := c.request("POST", base+"deployment-check", body, 200).Body.String()
	if !strings.Contains(res, "25.3.6") || strings.Contains(res, "current-secret") {
		t.Fatal("incorrect preflight")
	}
	res = c.request("POST", base+"deploy?version="+version, nil, 409).Body.String()
	apply := <-requests
	if apply.Type != "apply" || apply.Version != version || !strings.HasPrefix(apply.ID, deploymentPrefix) || !strings.Contains(res, apply.ID) {
		t.Fatal("missing task on lost reply")
	}
	c.request("POST", base+"deploy", nil, 409)
	if _, err := c.app.redeployApplied(s.ID); err == nil {
		t.Fatal("automatic retry was accepted")
	}
	next, err := c.app.serverConfig(s.ID)
	if err != nil || next.applied != nil || len(next.history) != 0 || c.app.deploymentState(next).Status != "unconfirmed" {
		t.Fatal("unknown response was treated as settled")
	}
	in.Port = 8000
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	bad := &AgentDeploymentResult{ID: apply.ID, Version: "wrong", OK: true}
	wrong := connectTaskAgent(t, c, s, bad)
	wrong.Close()
	if d, _ := st.GetDeployment(s.ID); d != nil {
		t.Fatal("mismatched version accepted")
	}
	ws = connectTaskAgent(t, c, s, &AgentDeploymentResult{ID: apply.ID, Version: version, OK: true, Msg: "not-for-ui"})
	end := time.Now().Add(5 * time.Second)
	for {
		next, err = c.app.serverConfig(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		if next.task == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no receipt after reconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if next.applied == nil || next.applied.Inbounds[0].Port != 7000 || len(next.history) != 1 || next.history[0].TaskID != apply.ID || !next.history[0].OK || c.app.deploymentState(next).Status != "pending" {
		t.Fatal("reconciliation used the new draft, or lost the receipt")
	}
	res = c.request("POST", base+"deployment-task", map[string]string{"task_id": apply.ID}, 200).Body.String()
	if !strings.Contains(res, apply.ID) || strings.Contains(res, "current-secret") || strings.Contains(res, "not-for-ui") {
		t.Fatal("task output")
	}
	// Exercise a late result on the very same connection. A spoofed old
	// receipt cannot supersede an already consumed ID.
	if err := st.StartDeployment(s.ID, store.DeploymentTask{ID: "deploy-late", Version: next.snapshot.Version}, &next.snapshot); err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteJSON(msgIn{Type: "result", ID: apply.ID, Version: version, OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteJSON(msgIn{Type: "result", ID: "deploy-late", Version: next.snapshot.Version, OK: false, Msg: "xray 配置校验失败 current-secret"}); err != nil {
		t.Fatal(err)
	}
	end = time.Now().Add(5 * time.Second)
	for {
		inputs, err := st.DeploymentInputs(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		if inputs.Task == nil {
			if len(inputs.History) != 2 || inputs.History[0].OK || strings.Contains(inputs.History[0].Error, "current-secret") || inputs.Applied.Version != version {
				t.Fatal("late failure changed published version or leaked raw output")
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("lost late reply")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDeploymentRestoreDraft(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	s, err := st.CreateServer("test", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/servers/%d/deployment-restore", s.ID)
	in, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Name: "before", Protocol: "vless", Port: 8443, Enabled: true, Params: `{"uuid":"old-secret"}`})
	if err != nil {
		t.Fatal(err)
	}
	commit := func(at int64) string {
		p, err := c.app.serverConfig(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.snapshot.AppliedAt = at
		if err := st.RecordDeployment(s.ID, store.DeploymentReceipt{At: at, Version: p.snapshot.Version, OK: true}, &p.snapshot); err != nil {
			t.Fatal(err)
		}
		return p.snapshot.Version
	}
	old := commit(1)
	in.Name = "changed"
	in.Port = 8444
	in.Params = `{"uuid":"new-secret"}`
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	newNode, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Name: "new", Protocol: "vless", Port: 8445, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	last := commit(2)
	var raw string
	if err := st.DB().QueryRow("SELECT group_concat(template) FROM deployment_versions").Scan(&raw); err != nil || strings.Contains(raw, "secret") {
		t.Fatal("secret in historical version")
	}
	body := map[string]any{"version": old, "draft_version": last}
	preview := c.request("POST", base, body, 200).Body
	var data struct {
		Revision string
		Changes  []deploymentChange
	}
	if json.Unmarshal(preview.Bytes(), &data) != nil || data.Revision == "" || len(data.Changes) != 2 || strings.Contains(preview.String(), "secret") {
		t.Fatal("invalid preview")
	}
	cur, _ := st.GetInbound(in.ID)
	if cur.Port != 8444 {
		t.Fatal("preview modified draft")
	}
	body["confirm"] = true
	body["revision"] = "wrong"
	c.request("POST", base, body, 409)
	body["revision"] = data.Revision
	c.request("POST", base, body, 200)
	cur, _ = st.GetInbound(in.ID)
	other, _ := st.GetInbound(newNode.ID)
	applied, _ := st.GetDeployment(s.ID)
	if cur.Port != 8443 || cur.Name != "before" || cur.Params != in.Params || other.Enabled || applied.Version != last {
		t.Fatal("rollback restored credentials or published changes")
	}
	c.request("POST", base, body, 409)
	if err := st.DeleteInbound(in.ID); err != nil {
		t.Fatal(err)
	}
	p, _ := c.app.serverConfig(s.ID)
	c.request("POST", base, map[string]any{"version": old, "draft_version": p.snapshot.Version}, 409)
}

func TestDeploymentPreflightCategories(t *testing.T) {
	plan := &deploymentPlan{snapshot: store.Deployment{Inbounds: []store.Inbound{{Protocol: "shadowtls", Core: "ext", Port: 1234}, {Protocol: "tuic", Security: "tls", Port: 443}}}, external: []extProc{{Bin: "shadow-tls"}}, singbox: map[string]any{}}
	req := plan.preflightRequest()
	if len(req.Ports) != 3 || req.Ports[1].Port != 1235 || req.Ports[2].Network != "udp" || len(req.LocalTLS) != 1 {
		t.Fatal("invalid preflight dependencies")
	}
	report := &PreflightReport{OS: "linux", Arch: "arm64", Certificate: "missing", Components: map[string]DeploymentComponent{
		"xray": {Installed: true, Version: "token-should-not-escape"}, "shadow-tls": {}, "sing-box": {},
	}, Listeners: []string{"free", "used", "unknown"}}
	var out deploymentPreflight
	plan.describePreflight(&out, req, report)
	raw, _ := json.Marshal(out)
	if !out.Blocked || !strings.Contains(string(raw), "TCP 1235") || !strings.Contains(string(raw), "私钥") || !strings.Contains(string(raw), "AMD64") || strings.Contains(string(raw), "token-") {
		t.Fatal("missing hard blockers or exposed Agent text")
	}
	legacy := plan.preflight(context.Background(), &agentConn{})
	if legacy.Blocked || legacy.Checks[0].State != "unknown" {
		t.Fatal("legacy should be explicit about uncertainty")
	}
}

func TestDeploymentPreflightOpenRC(t *testing.T) {
	plan := &deploymentPlan{}
	var missing deploymentPreflight
	plan.describePreflight(&missing, PreflightRequest{Components: []string{"xray"}}, &PreflightReport{
		OS: "linux", Arch: "amd64", OpenRC: true, Components: map[string]DeploymentComponent{"xray": {}},
	})
	if !missing.Blocked || len(missing.Checks) != 2 || !strings.Contains(missing.Checks[1].Detail, "组件管理") {
		t.Fatal("missing OpenRC component resolution")
	}
	report := &PreflightReport{OS: "linux", Arch: "amd64", OpenRC: true, Components: map[string]DeploymentComponent{
		"xray": {Installed: true, Version: "25.3.6"}, "sing-box": {ServiceUnavailable: true},
		"shadow-tls": {Installed: true}, "snell-server": {}, "snell-server-v5": {},
	}}
	for _, name := range []string{"xray", "sing-box", "shadow-tls", "snell-server", "snell-server-v5"} {
		var out deploymentPreflight
		plan.describePreflight(&out, PreflightRequest{Components: []string{name}}, report)
		if len(out.Checks) != 2 || !strings.Contains(out.Checks[0].Detail, "OpenRC") || out.Blocked != (name != "xray") {
			t.Fatalf("unexpected %s preflight %+v", name, out)
		}
		if name == "sing-box" && !strings.Contains(out.Checks[1].Detail, "rc-service") {
			t.Fatal("missing service resolution")
		}
		if name != "xray" && name != "sing-box" && !strings.Contains(out.Checks[1].Detail, "systemd") {
			t.Fatal("missing extension restriction")
		}
	}
}
