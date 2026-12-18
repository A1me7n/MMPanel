package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"mmpanel/internal/store"
)

type testClient struct {
	t        *testing.T
	app      *API
	password string
	session  *http.Cookie
}

func newTestClient(t *testing.T) *testClient {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "mmpanel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.DB().Close() })
	// The temporary database is discarded after each test.
	if _, err := st.DB().Exec("PRAGMA synchronous=OFF"); err != nil {
		t.Fatal(err)
	}
	password, err := st.EnsureAdmin("admin")
	if err != nil {
		t.Fatal(err)
	}
	// Register the real HTTP handlers without starting the long-running pollers.
	app := &API{st: st, hub: NewHub(), mux: http.NewServeMux(), dbPath: dbPath}
	app.routes()

	return &testClient{t: t, app: app, password: password}
}

func (c *testClient) request(method, path string, body any, status int) *httptest.ResponseRecorder {
	t := c.t
	t.Helper()
	var b bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &b)
	req.Header.Set("Content-Type", "application/json")
	if c.session != nil && strings.HasPrefix(path, "/api/") {
		req.AddCookie(c.session)
	}
	rec := httptest.NewRecorder()
	c.app.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Fatalf("%s %s: got HTTP %d, want %d", method, path, rec.Code, status)
	}
	return rec
}

func (c *testClient) login() {
	c.t.Helper()
	login := c.request("POST", "/api/login", map[string]string{"username": "admin", "password": c.password}, http.StatusOK)
	for _, cookie := range login.Result().Cookies() {
		if cookie.Name == "mmp_s" {
			c.session = cookie
		}
	}
	if c.session == nil || c.session.Value == "" || !c.session.HttpOnly {
		c.t.Fatal("missing HttpOnly session cookie")
	}
}

func TestResourceLifecycle(t *testing.T) {
	client := newTestClient(t)
	request := client.request
	call := func(method, path string, body, data any) {
		t.Helper()
		rec := request(method, path, body, http.StatusOK)
		result := struct {
			OK    bool
			Error string
			Data  any
		}{Data: data}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || !result.OK {
			t.Fatalf("%s %s: %s (decode error: %v)", method, path, result.Error, err)
		}
	}
	checkOverview := func(count int) {
		t.Helper()
		rec := request("GET", "/api/overview", nil, http.StatusOK)
		var got struct {
			OK                                       bool
			Servers, Inbounds, Subscriptions, Online int
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !got.OK || got.Servers != count || got.Inbounds != count || got.Subscriptions != count || got.Online != 0 {
			t.Fatalf("want %d of each resource and no live agents, got %+v", count, got)
		}
	}

	request("GET", "/api/overview", nil, http.StatusUnauthorized)
	client.login()
	checkOverview(0)

	var server store.Server
	call("POST", "/api/servers", map[string]string{"name": "edge", "address": "edge.example.test"}, &server)
	var inbound store.Inbound
	call("POST", "/api/inbounds", map[string]any{
		"server_id": server.ID, "name": "entry", "protocol": "vless", "port": 8443,
	}, &inbound)
	if server.ID == 0 || inbound.ID == 0 || inbound.ServerID != server.ID || !inbound.Enabled {
		t.Fatal("expected an enabled inbound on the new server")
	}
	var user store.User
	call("POST", "/api/users", map[string]any{"name": "alice", "inbound_ids": []int64{inbound.ID}}, &user)
	var sub store.Subscription
	call("POST", "/api/subscriptions", map[string]any{"name": "shared", "inbound_ids": []int64{inbound.ID}}, &sub)
	if user.ID == 0 || user.UUID == "" || sub.ID == 0 || sub.Token == "" {
		t.Fatal("missing user or subscription identifiers")
	}
	checkOverview(1)

	// A regular subscription and a personal one must use different credentials.
	shared := "/sub/" + sub.Token + "?format=singbox"
	personal := "/sub/u/" + user.UUID + "?format=singbox"
	for _, path := range []string{shared, personal} {
		rec := request("GET", path, nil, http.StatusOK)
		var config struct {
			Outbounds []struct {
				Tag, Server, UUID string
				Port              int `json:"server_port"`
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &config); err != nil {
			t.Fatal(err)
		}
		if len(config.Outbounds) == 0 {
			t.Fatal("missing subscription outbounds")
		}
		node := config.Outbounds[0]
		if node.Tag != "entry" || node.Server != "edge.example.test" || node.Port != 8443 {
			t.Fatal("subscription does not match the saved inbound")
		}
		if node.UUID == "" || (node.UUID == user.UUID) != (path == personal) {
			t.Fatal("unexpected subscription credentials")
		}
	}

	call("DELETE", fmt.Sprintf("/api/subscriptions/%d", sub.ID), nil, nil)
	request("GET", shared, nil, http.StatusNotFound)
	call("DELETE", fmt.Sprintf("/api/users/%d", user.ID), nil, nil)
	request("GET", personal, nil, http.StatusNotFound)
	call("DELETE", fmt.Sprintf("/api/inbounds/%d", inbound.ID), nil, nil)
	call("DELETE", fmt.Sprintf("/api/servers/%d", server.ID), nil, nil)
	checkOverview(0)
	call("POST", "/api/logout", nil, nil)
	request("GET", "/api/overview", nil, http.StatusUnauthorized)
}
