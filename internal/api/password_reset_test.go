package api

import (
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestLocalPasswordResetWhilePanelIsOnline(t *testing.T) {
	c := newTestClient(t)
	c.login()
	c.request("GET", "/api/me", nil, 200)
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	const newPassword = "only-for-this-test"
	if err := store.ResetLocalPassword(c.app.dbPath, "admin", func(string) ([]byte, error) { return []byte(newPassword), nil }); err != nil {
		t.Fatal(err)
	}
	c.request("GET", "/api/me", nil, 401)
	login := map[string]string{"username": "admin", "password": c.password}
	c.request("POST", "/api/login", login, 401)
	login["password"] = newPassword
	reply := c.request("POST", "/api/login", login, 200)
	if len(reply.Result().Cookies()) > 0 || !strings.Contains(reply.Body.String(), `"need_2fa":true`) {
		t.Fatal("reset did not preserve MFA")
	}
	login["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	reply = c.request("POST", "/api/login", login, 200)
	for _, cookie := range reply.Result().Cookies() {
		if cookie.Name == "mmp_s" {
			c.session = cookie
		}
	}
	c.request("GET", "/api/me", nil, 200)
}
