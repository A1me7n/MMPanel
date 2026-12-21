package api

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"mmpanel/internal/store"
)

const policyOrigin = "https://panel.example"

func policyRequest(c *testClient, method, path, origin string, body any, status int) *httptest.ResponseRecorder {
	c.t.Helper()
	buf, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	r := httptest.NewRequest(method, policyOrigin+path, bytes.NewReader(buf))
	r.AddCookie(c.session)
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	c.app.ServeHTTP(rec, r)
	if rec.Code != status {
		c.t.Fatalf("%s %s got %d, want %d: %s", method, path, rec.Code, status, rec.Body)
	}
	return rec
}

func TestAgentPermissionsOfflineChange(t *testing.T) {
	c := newTestClient(t)
	s, err := c.app.st.CreateServer("edge", "one.example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/servers/%d/vps/permissions", s.ID)
	c.request("GET", path, nil, 401)
	c.login()
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	view := policyRequest(c, "GET", path, policyOrigin, nil, 200)
	var data struct {
		Name, Address string
		Secure, TOTP  bool
		Permissions   store.AgentPermissions
	}
	if err := json.Unmarshal(view.Body.Bytes(), &data); err != nil || data.Name != s.Name || data.Address != s.Address || !data.Secure || !data.TOTP || data.Permissions.Revision == "" {
		t.Fatal("incomplete permission view")
	}
	for _, sensitive := range []string{s.Token, c.password, secret, "terminal_epoch"} {
		if strings.Contains(view.Body.String(), sensitive) {
			t.Fatal("permission response disclosed sensitive fields")
		}
	}
	body := map[string]any{"revision": data.Permissions.Revision, "confirm": true, "upgrade": false, "firewall": true, "service": true, "password": "wrong"}
	for _, origin := range []string{"", "https://other.example"} {
		policyRequest(c, "PUT", path, origin, body, 403)
	}
	c.request("PUT", path, body, 403)
	policyRequest(c, "PUT", path, policyOrigin, body, 400)
	body["terminal"] = true
	policyRequest(c, "PUT", path, policyOrigin, body, 403)
	body["password"] = c.password
	policyRequest(c, "PUT", path, policyOrigin, body, 403)
	body["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	mu := new(sync.Mutex)
	c.app.deployments.Store(s.ID, mu)
	mu.Lock()
	policyRequest(c, "PUT", path, policyOrigin, body, 409)
	mu.Unlock()
	before, err := c.app.st.AgentPermissions(s.ID)
	if err != nil || before != data.Permissions {
		t.Fatal("invalid request changed permission")
	}
	policyRequest(c, "PUT", path, policyOrigin, body, 200)
	policyRequest(c, "PUT", path, policyOrigin, body, 409)
	got, err := c.app.st.AgentPermissions(s.ID)
	if err != nil || !got.Terminal || !got.Firewall || !got.Service || got.Upgrade || got.Revision == before.Revision {
		t.Fatal("permission update affected unrelated flags")
	}
	found := false
	events, err := c.app.st.ListSecurityEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Kind == "agent_permissions_changed" {
			found = true
		}
		for _, sensitive := range []string{s.Token, c.password, secret} {
			if strings.Contains(event.Detail, sensitive) {
				t.Fatal("secret in permission audit")
			}
		}
	}
	if !found {
		t.Fatal("missing policy audit")
	}
}

func TestAgentPermissionsEnforced(t *testing.T) {
	c := newTestClient(t)
	s, err := c.app.st.CreateServer("edge", "one.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c.login()
	c.app.hub.ops.source.Transport = agentReleaseStub{}
	prefix := fmt.Sprintf("/api/servers/%d", s.ID)
	path := prefix + "/vps/permissions"
	ts := httptest.NewServer(c.app)
	t.Cleanup(ts.Close)
	hello := msgIn{Version: "0.21.1", VPSManagement: true, AgentOps: &AgentCapabilities{TerminalUser: "ops", Arch: "arm64", Upgrade: true}}
	ws := agentOpsConnect(t, c, ts.URL, s.Token, s.ID, hello)
	conn := c.app.hub.Get(s.ID)
	stream := conn.terminal.claim(rand.Text())
	if stream == nil {
		t.Fatal("no active Agent stream")
	}
	defer conn.terminal.release(stream)
	p, err := c.app.st.AgentPermissions(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"revision": p.Revision, "confirm": true, "terminal": false, "upgrade": false, "service": false, "firewall": false, "password": c.password}
	policyRequest(c, "PUT", path, policyOrigin, body, 200)
	select {
	case <-stream.ctx.Done():
	default:
		t.Fatal("active Agent terminal survived revocation")
	}
	for _, op := range []struct {
		path    string
		request any
	}{
		{"/vps/terminal", map[string]any{"mode": "agent", "ref": "test", "confirm": true}},
		{"/vps/terminal", map[string]any{"port": 22, "fingerprint": "SHA256:" + strings.Repeat("A", 43)}},
		{"/vps/preview", struct{}{}},
		{"/vps/apply", struct{}{}},
		{"/vps/service", map[string]string{"service": "xray", "action": "start"}},
		{"/vps/service", map[string]string{"service": "sing-box", "action": "restart"}},
		{"/agent-update/check", struct{}{}},
		{"/agent-update/apply", struct{}{}},
	} {
		rec := policyRequest(c, "POST", prefix+op.path, policyOrigin, op.request, 403)
		if !strings.Contains(rec.Body.String(), "已关闭") {
			t.Fatalf("unexpected denial for %s: %s", op.path, rec.Body)
		}
	}
	for _, list := range []string{"/api/agent-ops", "/api/monitor", "/api/servers"} {
		got := c.request("GET", list, nil, 200).Body.String()
		if !strings.Contains(got, `"upgrade_disabled":true`) || strings.Contains(got, `"upgrade":true`) || strings.Contains(got, `"terminal_user":`) {
			t.Fatalf("%s exposed disabled actions", list)
		}
	}
	go func() {
		for {
			var out msgOut
			if ws.ReadJSON(&out) != nil {
				return
			}
			if out.Type != "vps" || out.VPS == nil || (out.VPS.Mode != "inspect" && out.VPS.Action != "logs") {
				t.Error("forbidden write sent to Agent")
				return
			}
			v := VPSReport{ServiceControl: true, ServiceLogs: true, Terminal: &VPSTerminal{Port: 22, Fingerprint: "SHA256:" + strings.Repeat("A", 43)}}
			if ws.WriteJSON(msgIn{ID: out.ID, Type: "vps", OK: true, VPS: &v}) != nil {
				return
			}
		}
	}()
	status := c.request("GET", prefix+"/vps", nil, 200)
	var data struct{ Status VPSReport }
	if json.Unmarshal(status.Body.Bytes(), &data) != nil || !data.Status.ServiceLogs || data.Status.ServiceControl || data.Status.Lock != "policy" || data.Status.Terminal != nil || data.Status.AgentTerminalUser != "" {
		t.Fatal("incorrect permissions in VPS status")
	}
	policyRequest(c, "POST", prefix+"/vps/service", policyOrigin, map[string]string{"service": "xray", "action": "logs"}, 200)
	current, err := c.app.st.AgentPermissions(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	body["revision"] = current.Revision
	body["terminal"] = true
	policyRequest(c, "PUT", path, policyOrigin, body, 200)
	// A ticket created before the off/on transition cannot be replayed.
	r := httptest.NewRequest("GET", policyOrigin+prefix+"/vps/terminal", nil)
	r.AddCookie(c.session)
	r.Header.Set("Origin", policyOrigin)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	conn.vpsMu.Lock()
	conn.terminalTicket = &terminalTicket{session: firewallSession(r), expires: time.Now().Add(time.Minute), permissionEpoch: p.TerminalEpoch}
	conn.vpsMu.Unlock()
	rec := httptest.NewRecorder()
	c.app.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "权限") {
		t.Fatalf("stale ticket not rejected by permission check: %d %s", rec.Code, rec.Body)
	}
	agentOpsConnect(t, c, ts.URL, s.Token, s.ID, msgIn{Version: "0.18.1"})
	for _, action := range []string{"check", "apply"} {
		got := policyRequest(c, "POST", prefix+"/agent-update/bootstrap/"+action, policyOrigin, struct{}{}, 403)
		if !strings.Contains(got.Body.String(), "已关闭") {
			t.Fatal("legacy SSH did not check upgrade policy")
		}
	}
}

func TestAgentPermissionsStaleUpgrade(t *testing.T) {
	c := newTestClient(t)
	s, err := c.app.st.CreateServer("edge", "one.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c.login()
	c.app.hub.ops.source.Transport = agentReleaseStub{}
	conn := &agentConn{srvID: s.ID, ops: AgentCapabilities{Upgrade: true, Arch: "arm64"}, version: "0.21.0"}
	c.app.hub.Set(conn)
	defer c.app.hub.Del(s.ID, conn)
	prefix := fmt.Sprintf("/api/servers/%d/agent-update/", s.ID)
	preview := policyRequest(c, "POST", prefix+"check", policyOrigin, struct{}{}, 200)
	var plan struct{ ID string }
	if json.Unmarshal(preview.Body.Bytes(), &plan) != nil || plan.ID == "" {
		t.Fatal("missing upgrade preview")
	}
	for _, allow := range []bool{false, true} {
		p, err := c.app.st.AgentPermissions(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.Upgrade = allow
		if err := c.app.st.SetAgentPermissions(s.ID, p, "", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	policyRequest(c, "POST", prefix+"apply", policyOrigin, map[string]string{"id": plan.ID}, 409)
}
