package api

import (
	"encoding/json"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestTOTPWindow(t *testing.T) {
	// RFC 6238 SHA-1 vector at 59 seconds, truncated to the six displayed digits.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if !totpVerifyAt(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("failed to check the reference code")
	}
	now := time.Unix(3000, 0)
	for counter := 98; counter <= 102; counter++ {
		code := totpCode(secret, uint64(counter))
		if got, want := totpVerifyAt(secret, code, now), counter >= 99 && counter <= 101; got != want {
			t.Errorf("counter %d: accepted=%v, want %v", counter, got, want)
		}
	}
}

func TestTwoFactorLogin(t *testing.T) {
	c := newTestClient(t)
	c.login()
	setup := c.request("POST", "/api/2fa/setup", nil, 200)
	var result struct{ Secret string }
	if err := json.Unmarshal(setup.Body.Bytes(), &result); err != nil || result.Secret == "" {
		t.Fatal("missing setup secret")
	}
	currentCode := func() string {
		return totpCode(result.Secret, uint64(time.Now().Unix()/30))
	}
	valid := map[string]string{"code": currentCode()}
	invalid := map[string]string{"code": "bad"}
	c.request("POST", "/api/2fa/enable", invalid, 400)
	c.request("POST", "/api/2fa/enable", valid, 200)
	c.request("POST", "/api/2fa/setup", nil, 409)
	c.request("POST", "/api/2fa/enable", valid, 409)
	c.request("POST", "/api/2fa/disable", invalid, 400)
	if c.app.st.GetSetting("totp_pending") != "" || c.app.st.GetSetting("totp_secret") != result.Secret {
		t.Fatal("the active secret was replaced or a pending key was left behind")
	}
	c.request("POST", "/api/logout", nil, 200)
	c.session = nil
	body := map[string]string{"username": "admin", "password": c.password}
	prompt := c.request("POST", "/api/login", body, 200)
	var need struct {
		Need2FA bool `json:"need_2fa"`
	}
	if err := json.Unmarshal(prompt.Body.Bytes(), &need); err != nil || !need.Need2FA || len(prompt.Result().Cookies()) != 0 {
		t.Fatal("expected a challenge without creating a session")
	}
	body["code"] = "bad"
	if r := c.request("POST", "/api/login", body, 401); len(r.Result().Cookies()) != 0 {
		t.Fatal("invalid code created a session")
	}
	body["code"] = currentCode()
	login := c.request("POST", "/api/login", body, 200)
	if len(login.Result().Cookies()) != 1 {
		t.Fatal("missing authenticated session")
	}
	c.session = login.Result().Cookies()[0]
	events, err := c.app.st.ListSecurityEvents(10)
	if err != nil || len(events) != 4 || events[0].Kind != "login_ok" || events[1].Kind != "login_fail" || events[2].Kind != "totp_enabled" || events[3].Kind != "login_ok" {
		t.Fatalf("unexpected events: %+v (%v)", events, err)
	}
	c.request("POST", "/api/2fa/disable", map[string]string{"code": currentCode()}, 200)
	if c.app.totpEnabled() {
		t.Fatal("second factor is still enabled")
	}
}

func TestSettingsPartialUpdate(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	c.request("POST", "/api/settings", map[string]string{"tls_cert_name": "missing"}, 400)
	pem, key := localCertPair(t, "panel.example.test", time.Hour)
	if err := st.UpsertCert(&store.Cert{Name: "tls", CertPEM: pem, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	c.request("POST", "/api/settings", map[string]string{
		"tg_bot_token": "bot", "tg_chat_id": "chat", "webhook_url": "hook", "tls_cert_name": "tls",
	}, 200)
	c.request("POST", "/api/settings", map[string]string{
		"tg_chat_id": "  test  ", "tg_bot_token": "", "totp_secret": "no",
	}, 200)
	for key, want := range map[string]string{
		"tg_chat_id": "test", "tg_bot_token": "", "webhook_url": "hook", "tls_cert_name": "tls", "totp_secret": "",
	} {
		if st.GetSetting(key) != want {
			t.Errorf("unexpected value for %s", key)
		}
	}
	c.request("POST", "/api/settings", map[string]string{"webhook_url": "", "tls_cert_name": ""}, 200)
	if st.GetSetting("tls_cert_name") != "" || st.GetSetting("webhook_url") != "" {
		t.Error("could not clear webhook or TLS")
	}
}

func TestDefaultTemplate(t *testing.T) {
	c := newTestClient(t)
	c.request("DELETE", "/api/templates/default", nil, 401)
	c.login()
	st := c.app.st
	first := map[string]any{"name": "first", "content": "original", "active": true}
	c.request("POST", "/api/templates", first, 200)
	c.request("POST", "/api/templates", map[string]any{"name": "second", "active": false}, 200)
	first["id"] = 1
	delete(first, "active")
	c.request("POST", "/api/templates", first, 200)
	if st.GetSetting("clash_template_id") != "1" {
		t.Fatal("editing templates changed the default")
	}
	first["active"] = false
	c.request("POST", "/api/templates", first, 200)
	if st.GetSetting("clash_template_id") != "" {
		t.Fatal("active=false did not unset the default")
	}
	first["active"] = true
	c.request("POST", "/api/templates", first, 200)
	c.request("DELETE", "/api/templates/default", nil, 200)
	templates, err := st.ListTemplates()
	if err != nil || len(templates) != 2 || templates[0].Content != "original" || st.GetSetting("clash_template_id") != "" {
		t.Fatal("unexpected templates after clearing default")
	}
}
