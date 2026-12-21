package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestComponentAuthorizationAndReceipt(t *testing.T) {
	c := newTestClient(t)
	s, err := c.app.st.CreateServer("edge", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/servers/%d/components/", s.ID)
	c.request("POST", base+"status", nil, 401)
	c.login()
	policyRequest(c, "POST", base+"apply", "https://other.example", nil, 403)
	host := httptest.NewTLSServer(c.app)
	defer host.Close()
	dialer := websocket.Dialer{TLSClientConfig: host.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	ws, _, err := dialer.Dial("wss"+strings.TrimPrefix(host.URL, "https")+"/agent/ws?token="+s.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if err = ws.WriteJSON(msgIn{Type: "hello", Version: "test", Components: true, ComponentWrite: true}); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(6 * time.Second)
	for c.app.hub.Get(s.ID) == nil {
		if time.Now().After(end) {
			t.Fatal("agent not connected")
		}
		time.Sleep(time.Millisecond)
	}
	policyRequest(c, "POST", base+"apply", policyOrigin, map[string]any{}, 403)
	policyRequest(c, "POST", base+"status", policyOrigin, map[string]string{"name": "other"}, 400)
	policyRequest(c, "POST", base+"check", policyOrigin, map[string]string{"name": "xray", "url": "https://untrusted.test/"}, 400)
	p, err := c.app.st.AgentPermissions(s.ID)
	if err != nil || p.Components {
		t.Fatal("writes enabled by default")
	}
	p.Components = true
	if err = c.app.st.SetAgentPermissions(s.ID, p, "127.0.0.1", "admin"); err != nil {
		t.Fatal(err)
	}
	c.app.hub.ops.source.Transport = cfTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/repos/XTLS/Xray-core/releases/latest" {
			t.Fatal("unexpected remote path")
		}
		doc := `{"tag_name":"v2.0.0","assets":[{"id":42,"name":"Xray-linux-64.zip","size":1234,"state":"uploaded","digest":"sha256:` + strings.Repeat("a", 64) + `"}]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc))}, nil
	})
	result := make(chan bool, 1)
	go func() {
		cur := ComponentStatus{Name: "xray", Arch: "amd64", Version: "1.0.0", Digest: strings.Repeat("b", 64), Service: "active", Config: "valid"}
		for _, mode := range []string{"status", "upgrade"} {
			var req msgOut
			ws.SetReadDeadline(time.Now().Add(12 * time.Second))
			if ws.ReadJSON(&req) != nil || req.Type != "component" || req.Component == nil || !req.Component.Valid() || req.Component.Mode != mode {
				result <- false
				return
			}
			if mode == "upgrade" {
				cur.Previous, cur.PreviousDigest = cur.Version, cur.Digest
				cur.Version, cur.Digest = "2.0.0", strings.Repeat("c", 64)
			}
			if ws.WriteJSON(msgIn{Type: "result", OK: true, ID: req.ID, Component: &cur}) != nil {
				result <- false
				return
			}
		}
		result <- true
	}()
	preview := policyRequest(c, "POST", base+"check", policyOrigin, map[string]string{"name": "xray"}, 200)
	var plan struct{ ID string }
	if json.Unmarshal(preview.Body.Bytes(), &plan) != nil || plan.ID == "" {
		t.Fatal("no confirmation ID")
	}
	body := map[string]any{"id": plan.ID, "password": "wrong", "confirm": true}
	policyRequest(c, "POST", base+"apply", policyOrigin, body, 403)
	body["password"] = c.password
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err = c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	policyRequest(c, "POST", base+"apply", policyOrigin, body, 403)
	body["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	policyRequest(c, "POST", base+"apply", policyOrigin, body, 200)
	if !<-result {
		t.Fatal("Agent received an unexpected operation")
	}
	policyRequest(c, "POST", base+"apply", policyOrigin, body, 409)
	events, err := c.app.st.ListSecurityEvents(10)
	if err != nil || len(events) == 0 {
		t.Fatal("missing audit")
	}
	verified := false
	for _, e := range events {
		if strings.Contains(e.Detail, c.password) || strings.Contains(e.Detail, secret) || strings.Contains(e.Detail, plan.ID) {
			t.Fatal("secret in audit")
		}
		verified = verified || e.Kind == "component_verified"
	}
	if !verified {
		t.Fatal("success was not audited")
	}
}
