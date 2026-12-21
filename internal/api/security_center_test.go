package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func securityWrite(c *testClient, method, path string, body any, want int) {
	c.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	r := httptest.NewRequest(method, "https://panel.example"+path, bytes.NewReader(raw))
	r.Header.Set("Origin", "https://panel.example")
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(c.session)
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	if w.Code != want {
		c.t.Fatalf("%s %s: got %d want %d", method, path, w.Code, want)
	}
}

func TestSecurityCenterSessions(t *testing.T) {
	c := newTestClient(t)
	for _, url := range []string{"/api/security/center", "/api/security/sessions", "/api/security/events"} {
		c.request("GET", url, nil, 401)
	}
	c.login()
	first := c.session
	c.login()
	second := c.session
	c.login()
	rec := c.request("GET", "/api/security/sessions", nil, 200)
	var list struct{ Data []store.LoginSession }
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Data) != 3 {
		t.Fatal("session list", err)
	}
	for _, token := range []string{first.Value, second.Value, c.session.Value} {
		if strings.Contains(rec.Body.String(), token) {
			t.Fatal("session credential in response")
		}
	}
	me := list.Data[0]
	if !me.Current || me.IP != "192.0.2.1" || me.ActiveAt == 0 || me.LoginAt == 0 || me.Device == "" || !sessionRef.MatchString(me.ID) || list.Data[1].Current {
		t.Fatal("missing or invalid login metadata")
	}
	if _, ok := c.app.st.CheckSession(me.ID); ok {
		t.Fatal("display id usable as login")
	}
	const revoke = "/api/security/sessions/revoke"
	post := func(id string, status int) {
		t.Helper()
		securityWrite(c, "POST", revoke, map[string]any{"id": id, "confirm": true}, status)
	}
	c.request("POST", revoke, map[string]any{"id": "others", "confirm": true}, 403)
	securityWrite(c, "POST", revoke, map[string]any{"id": "others"}, 400)
	post(c.session.Value, 400)
	post(me.ID, 409)
	post(list.Data[1].ID, 200)
	post(list.Data[1].ID, 409)
	post("others", 200)
	c.request("GET", "/api/me", nil, 200)
	for _, cookie := range []string{first.Value, second.Value} {
		c.session.Value = cookie
		c.request("GET", "/api/me", nil, 401)
	}
}

func TestSecurityCenterChecksAndAudit(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	for key, value := range map[string]string{"cf_api_token": "cf-test-secret", "mcp_token": "mcp-test-secret", "webhook_url": "http://example.invalid/private-endpoint", "tg_bot_token": "tg-test-secret", "tg_chat_id": "12345"} {
		if err := st.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := st.CreateServer("test machine", "192.0.2.103")
	if err != nil {
		t.Fatal(err)
	}
	c.app.listener.Store(&listenerInfo{TLS: false, Loopback: false, HTTPSAddress: "127.0.0.1:2053"})
	rec := c.request("GET", "/api/security/center", nil, 200)
	var data struct {
		Checks  []securityCheck
		Agents  []securityAgent
		Alerts  loginAlerts
		Targets []string
		Secure  bool
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Agents) != 1 || data.Agents[0].ID != srv.ID || !data.Agents[0].Permissions.Terminal || data.Secure || data.Alerts.count() != 3 || len(data.Targets) != 2 {
		t.Fatal("unexpected security overview")
	}
	states := map[string]string{}
	for _, v := range data.Checks {
		states[v.Key] = v.State
	}
	for k, v := range map[string]string{"browser": "risk", "listener": "risk", "origin": "warn", "totp": "risk", "webhook": "risk", "certs": "info", "access": "info", "alerts": "ok"} {
		if states[k] != v {
			t.Errorf("check %s got %s, want %s", k, states[k], v)
		}
	}
	path := fmt.Sprintf("/api/servers/%d", srv.ID)
	c.request("POST", path+"/deploy", nil, 500)
	rotated := c.request("POST", path+"/token", nil, 200)
	var result struct{ Token string }
	if json.Unmarshal(rotated.Body.Bytes(), &result) != nil || result.Token == "" {
		t.Fatal("rotation failed")
	}
	audit := c.request("GET", "/api/security/events", nil, 200)
	for _, secret := range []string{srv.Token, result.Token, c.session.Value, c.password, "cf-test-secret", "mcp-test-secret", "private-endpoint", "tg-test-secret"} {
		if strings.Contains(rec.Body.String()+audit.Body.String(), secret) {
			t.Fatal("credential returned by checks or audit")
		}
	}
	events, err := st.ListSecurityEvents(3)
	if err != nil || len(events) != 3 {
		t.Fatal("missing events", err)
	}
	detail := fmt.Sprintf("VPS %d", srv.ID)
	if !strings.HasPrefix(events[1].Detail, detail+" · "+deploymentPrefix) || events[1].Detail != events[2].Detail {
		t.Fatal("missing or mismatched deployment task in audit")
	}
	for i, kind := range []string{"agent_token_rotated", "deploy_failed", "deploy_requested"} {
		e := events[i]
		if e.Kind != kind || e.Username != "admin" || i == 0 && e.Detail != detail {
			t.Fatal("audit kind/actor mismatch", kind)
		}
	}
}

func TestSecurityLoginAlerts(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	if err := st.SetSetting("webhook_url", "https://example.invalid/test-only"); err != nil {
		t.Fatal(err)
	}
	c.login()
	c.login()
	var messages []string
	flush := func() {
		t.Helper()
		if err := c.app.processLoginAlerts(time.Now(), func(s string) { messages = append(messages, s) }); err != nil {
			t.Fatal(err)
		}
	}
	for range 6 {
		c.app.recordLoginFailure("192.0.2.23", "untrusted-field", "password")
	}
	flush()
	flush()
	if len(messages) != 1 || strings.Count(messages[0], "首次") != 1 || strings.Count(messages[0], "封禁") != 1 ||
		!strings.Contains(messages[0], "192.0.2.23") || strings.Contains(messages[0], "untrusted-field") {
		t.Fatal("unexpected, missing or duplicate alert")
	}
	const key = "JBSWY3DPEHPK3PXP"
	if err := st.SetSetting("totp_secret", key); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"password": c.password, "alerts": loginAlerts{Password: true}}
	const path = "/api/security/alerts"
	securityWrite(c, "PUT", path, map[string]any{"alerts": map[string]bool{"failures": true}}, 400)
	securityWrite(c, "PUT", path, body, 403)
	if c.app.loginAlerts().count() != 3 {
		t.Fatal("settings changed without second factor")
	}
	body["code"] = totpCode(key, uint64(time.Now().Unix()/30))
	securityWrite(c, "PUT", path, body, 200)
	if c.app.loginAlerts() != (loginAlerts{Password: true}) {
		t.Fatal("preferences not applied")
	}
	st.AddSecurityEvent("192.0.2.4", "login_ok", "admin", "new_ip")
	st.AddSecurityEvent("192.0.2.5", "login_blocked", "", "")
	flush()
	if len(messages) != 1 {
		t.Fatal("disabled alerts sent")
	}
	c.request("POST", "/api/password", map[string]string{"old": c.password, "new": "only-for-tests-123"}, 200)
	c.request("GET", "/api/me", nil, 401)
	if err := store.ResetLocalPassword(c.app.dbPath, "admin", func(string) ([]byte, error) { return []byte("test-local-reset"), nil }); err != nil {
		t.Fatal(err)
	}
	flush()
	flush()
	if len(messages) != 2 || !strings.Contains(messages[1], "本机重置") || !strings.Contains(messages[1], "面板修改") || strings.Contains(messages[1], "test") || strings.Contains(messages[1], key) {
		t.Fatal("reset notification missing or unsafe")
	}
}

func TestSecurityChangesRequireAudit(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	s, err := st.CreateServer("test", "192.0.2.8")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB().Exec(`CREATE TRIGGER fail_security_audit BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT,'test'); END`); err != nil {
		t.Fatal(err)
	}
	c.request("POST", fmt.Sprintf("/api/servers/%d/token", s.ID), nil, 500)
	if after, err := st.GetServer(s.ID); err != nil || after.Token != s.Token {
		t.Fatal("rotation not rolled back")
	}
	securityWrite(c, "PUT", "/api/security/alerts", map[string]any{"password": c.password, "alerts": loginAlerts{}}, 500)
	if c.app.loginAlerts().count() != 3 {
		t.Fatal("alerts changed without audit")
	}
}
