package api

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"mmpanel/internal/store"
)

// The controller exchanges real frames with a mock Agent. Nothing on the
// test host is inspected or modified.
func TestVPSFirewallAPI(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	s, err := st.CreateServer("lab", "lab.example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/servers/%d/vps", s.ID)
	c.request("GET", path, nil, 401)
	c.request("POST", path+"/apply", nil, 401)
	c.login()
	c.request("GET", path, nil, 409)
	c.app.hub.Set(&agentConn{srvID: s.ID, monitorOnly: true, canManageVPS: true})
	c.request("GET", path, nil, 409)
	c.app.hub.Del(s.ID, c.app.hub.Get(s.ID))
	c.app.hub.Set(&agentConn{srvID: s.ID})
	c.request("GET", path, nil, 409)
	c.app.hub.Del(s.ID, c.app.hub.Get(s.ID))
	n, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Name: "demo", Protocol: "vless", Port: 24321, Enabled: true, Params: `{"uuid":"secret-inbound"}`})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.app.serverConfig(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	d := plan.snapshot
	d.AppliedAt = time.Now().Unix()
	if err := st.RecordDeployment(s.ID, store.DeploymentReceipt{Version: d.Version, At: d.AppliedAt, OK: true}, &d); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Name: "pending", Protocol: "trojan", Port: 9999, Enabled: true, Params: `{"password":"draft-secret"}`}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(c.app)
	defer ts.Close()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/agent/ws?token="+s.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ws.Close()
		end := time.Now().Add(2 * time.Second)
		for c.app.hub.Get(s.ID) != nil && time.Now().Before(end) {
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := ws.WriteJSON(msgIn{Type: "hello", VPSManagement: true}); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(2 * time.Second)
	for c.app.hub.Get(s.ID) == nil {
		if time.Now().After(end) {
			t.Fatal("mock Agent did not connect")
		}
		time.Sleep(time.Millisecond)
	}
	const ip = "192.0.2.10"
	nonce := rand.Text()
	requests := make(chan VPSRequest, 20)
	go func() {
		for {
			var out msgOut
			if ws.ReadJSON(&out) != nil {
				return
			}
			if out.Type != "vps" || out.VPS == nil {
				return
			}
			v := out.VPS
			requests <- *v
			r := VPSReport{}
			switch v.Mode {
			case "inspect":
				r = VPSReport{Address: ip, Addresses: []string{ip}, UFW: "active", Rules: []VPSRule{{Listening: "pass", State: "default", Action: "allow"}}}
			case "preview":
				r.Nonce = nonce
			}
			if ws.WriteJSON(msgIn{ID: out.ID, Type: "vps", OK: true, VPS: &r}) != nil {
				return
			}
		}
	}()
	check := func(mode string) VPSRequest {
		t.Helper()
		select {
		case request := <-requests:
			if request.Mode != mode {
				t.Fatalf("unexpected %s request", request.Mode)
			}
			return request
		default:
			t.Fatalf("missing %s request", mode)
			return VPSRequest{}
		}
	}
	info := c.request("GET", path, nil, 200).Body.String()
	for _, secret := range []string{"pending", "secret-inbound", "draft-secret", s.Token, nonce, c.password} {
		if strings.Contains(info, secret) {
			t.Fatal("private data in status")
		}
	}
	if !strings.Contains(info, `"action":"allow"`) {
		t.Fatalf("missing eligible listener: %s", info)
	}
	if v := check("inspect"); len(v.Nodes) != 1 || v.Nodes[0].ID != n.ID {
		t.Fatal("unapplied drafts reached Agent")
	}
	body := map[string]any{"version": d.Version, "address": ip, "action": "allow", "inbound_id": n.ID, "network": "tcp"}
	for key, value := range map[string]any{"port": 22, "network": "udp", "action": "enable", "inbound_id": n.ID + 1, "address": "0.0.0.0/0"} {
		bad := map[string]any{}
		for k, v := range body {
			bad[k] = v
		}
		bad[key] = value
		c.request("POST", path+"/preview", bad, 400)
	}
	preview := func() string {
		t.Helper()
		rec := c.request("POST", path+"/preview", body, 200)
		var p struct{ ID string }
		if json.Unmarshal(rec.Body.Bytes(), &p) != nil || p.ID == "" || strings.Contains(rec.Body.String(), nonce) {
			t.Fatal("invalid preview")
		}
		req := check("preview")
		if len(req.Nodes) != 1 || req.Nodes[0].Port != n.Port || req.Action != "allow" {
			t.Fatal("wrong preview")
		}
		return p.ID
	}
	id := preview()
	confirm := map[string]string{"id": id, "password": c.password}
	c.request("HEAD", path, confirm, 204)
	original := c.session
	c.login()
	c.request("POST", path+"/apply", confirm, 409)
	c.session = original
	c.request("POST", path+"/apply", map[string]string{"id": id, "password": "wrong"}, 403)
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	c.request("POST", path+"/apply", confirm, 403)
	confirm["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	c.request("POST", path+"/apply", confirm, 200)
	if v := check("apply"); v.Nonce != nonce || v.Action != "" || len(v.Nodes) != 0 {
		t.Fatal("unbound request")
	}
	c.request("POST", path+"/apply", confirm, 409)
	events, err := st.ListSecurityEvents(15)
	if err != nil || len(events) < 2 || events[0].Kind != "firewall_verified" || events[1].Kind != "firewall_requested" {
		t.Fatal("missing audit evidence")
	}
	confirm["id"] = preview()
	n.Enabled = false
	if err := st.UpdateInbound(n); err != nil {
		t.Fatal(err)
	}
	c.request("POST", path+"/apply", confirm, 409)
	c.request("POST", path+"/preview", body, 400)
	if len(requests) != 0 {
		t.Fatal("invalid request reached Agent")
	}
}
