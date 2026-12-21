package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestAllowlistSource(t *testing.T) {
	for _, tc := range []struct {
		peer, host, forwarded, cf, want string
		verified                        bool
	}{
		{"192.0.2.4:1", "panel.example", "", "", "192.0.2.4", false},
		{"[::ffff:192.0.2.4]:1", "panel.example", "", "", "192.0.2.4", false},
		{"127.0.0.1:1", "127.0.0.1", "", "", "127.0.0.1", false},
		{"[::1]:1", "localhost", "", "", "::1", false},
		{"127.0.0.1:1", "panel.example", "", "", "", false},
		{"127.0.0.1:1", "127.0.0.1", "192.0.2.4", "", "", false},
		{"192.0.2.4:1", "panel.example", "", "198.51.100.1", "", false},
		{"104.16.1.2:1", "panel.example", "", "", "", false},
		{"127.0.0.1:1", "panel.example", "198.51.100.111", "192.0.2.4", "192.0.2.4", true},
		{"104.16.1.2:1", "panel.example", "", "2001:db8::1", "2001:db8::1", true},
		{"104.16.1.2:1", "panel.example", "", "127.0.0.1", "", true},
	} {
		r := httptest.NewRequest("GET", "https://"+tc.host+"/", nil)
		r.RemoteAddr = tc.peer
		if tc.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		if tc.cf != "" {
			r.Header.Set("CF-Connecting-IP", tc.cf)
		}
		if tc.verified {
			r = withVerifiedCFClient(r)
		}
		ip, _ := allowlistSource(r)
		if tc.want == "" && ip.IsValid() || tc.want != "" && ip.String() != tc.want {
			t.Fatalf("peer %s host %s: got %v, want %q", tc.peer, tc.host, ip, tc.want)
		}
	}
}

func TestAllowlistPolicyHTTP(t *testing.T) {
	c := newTestClient(t)
	const endpoint = "/api/security/allowlist"
	const origin = "https://panel.example"
	c.request("GET", endpoint, nil, 401)
	c.request("PUT", endpoint, nil, 401)
	c.login()
	do := func(method, path, peer, requestOrigin string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, origin+path, bytes.NewReader(b))
		r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(peer), 2222).String()
		r.Header.Set("Content-Type", "application/json")
		if requestOrigin != "" {
			r.Header.Set("Origin", requestOrigin)
		}
		r.AddCookie(c.session)
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: got %d want %d", method, path, w.Code, status)
		}
		return w
	}
	const own = "192.0.2.8"
	const other = "198.51.100.14"
	var initial struct {
		Revision string
		Current  string `json:"current_ip"`
		Enabled  bool
		Secure   bool
	}
	if json.Unmarshal(do("GET", endpoint, own, "", nil, 200).Body.Bytes(), &initial) != nil || initial.Enabled || !initial.Secure || initial.Current != own || initial.Revision == "" {
		t.Fatal("initial state")
	}
	data := map[string]any{"enabled": true, "entries": []string{own, "2001:db8:1::/48"}, "revision": initial.Revision, "password": c.password}
	do("PUT", endpoint, own, "", data, 403)
	do("PUT", endpoint, own, "https://wrong.example", data, 403)
	c.request("PUT", endpoint, data, 403)
	data["username"] = "operator"
	do("PUT", endpoint, own, origin, data, 400)
	delete(data, "username")
	data["password"] = "wrong"
	do("PUT", endpoint, own, origin, data, 403)
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	data["password"] = c.password
	do("PUT", endpoint, own, origin, data, 403)
	data["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	data["entries"] = []string{other}
	do("PUT", endpoint, own, origin, data, 400)
	data["entries"] = []string{own, "2001:db8:1::/48"}
	reply := do("PUT", endpoint, own, origin, data, 200)
	var saved struct {
		Enabled  bool
		Revision string
	}
	if json.Unmarshal(reply.Body.Bytes(), &saved) != nil || !saved.Enabled || saved.Revision == initial.Revision {
		t.Fatal("save failed")
	}
	do("PUT", endpoint, own, origin, data, 409)
	do("GET", "/api/me", own, "", nil, 200)
	do("GET", "/api/me", "2001:db8:1::f", "", nil, 200)
	for _, path := range []string{"/", "/index.html", "/assets/app.js", "/api/me", endpoint, "/api/servers/1/vps/terminal", "/api/settings", "/api/backup/download", "/api/public/other", "/api/login", "/api/health/other", "/agent/ws/extra"} {
		do("GET", path, other, "", nil, 403)
	}
	do("POST", "/api/login", other, origin, nil, 403)
	do("POST", "/mcp", other, origin, nil, 403)
	do("PUT", endpoint, other, origin, data, 403)
	for path, status := range map[string]int{
		"/api/health": 204, "/sub/health": 204, "/agent/ws": 401, "/status": 404, "/api/public/status": 404,
		"/agent.sh": 200, "/monitor.sh": 200, "/sub/a-valid-format": 404, "/sub/u/11111111-2222-3333-4444-555555555555": 404,
	} {
		do("GET", path, other, "", nil, status)
	}
	do("POST", "/api/settings", own, origin, map[string]string{"_admin_allowlist_v1": "disabled"}, 200)
	do("GET", "/api/me", other, "", nil, 403)
	data["revision"] = saved.Revision
	data["enabled"] = false
	do("PUT", endpoint, own, origin, data, 200)
	do("GET", "/api/me", other, "", nil, 200)
	events, err := c.app.st.ListSecurityEvents(25)
	raw, _ := json.Marshal(events)
	if err != nil || !bytes.Contains(raw, []byte("allowlist_enabled")) || !bytes.Contains(raw, []byte("allowlist_disabled")) || bytes.Contains(raw, []byte(c.password)) || bytes.Contains(raw, []byte(secret)) {
		t.Fatal("audit data incorrect")
	}
}

func TestAllowlistClosedUntilLocalRecovery(t *testing.T) {
	c := newTestClient(t)
	c.login()
	if err := c.app.st.SetSetting("_admin_allowlist_v1", "corrupted"); err != nil {
		t.Fatal(err)
	}
	res := c.request("GET", "/api/me", nil, 403)
	if !strings.Contains(res.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("denial should not be cached")
	}
	c.request("GET", "/api/health", nil, 204)
	if changed, err := store.DisableLocalAllowlist(c.app.dbPath); err != nil || !changed {
		t.Fatal(err)
	}
	c.request("GET", "/api/me", nil, 200)
}
