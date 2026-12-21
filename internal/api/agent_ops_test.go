package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestPanelProbeBoundaries(t *testing.T) {
	for _, endpoint := range []string{"ws://example.com/agent/ws", "wss://localhost/agent/ws", "wss://192.168.0.1/agent/ws", "wss://example.com:22/agent/ws", "wss://token@example.com/agent/ws", "wss://example.com/agent/ws?token=secret", "wss://example.com/arbitrary"} {
		if ProbePanel(endpoint) != "" {
			t.Fatal("accepted unexpected endpoint", endpoint)
		}
	}
	if host := ProbePanel("wss://example.com:443/agent/ws"); host != "example.com" {
		t.Fatal(host)
	}
	var calls atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "HEAD" || r.URL.Path != "/" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.TLS.ServerName != "example.com" {
			t.Error("unexpected probe request")
		}
		http.Redirect(w, r, "https://127.0.0.1/secret", 302)
	}))
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ips := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	n := sourceNetwork{
		roots:  roots,
		lookup: func(context.Context, string, string) ([]netip.Addr, error) { return ips, nil },
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "8.8.8.8:443" || network != "tcp" {
				t.Error("unexpected destination")
			}
			return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
		},
	}
	if p := n.measure(t.Context(), "example.com"); p.Error != "" || p.Status != 302 || calls.Load() != 1 {
		t.Fatal(p)
	}
	ips = append(ips, netip.MustParseAddr("10.0.0.1"))
	if p := n.measure(t.Context(), "example.com"); p.Error != "blocked" || calls.Load() != 1 {
		t.Fatal("mixed DNS addresses accepted", p)
	}
	var dials atomic.Int32
	ips = []netip.Addr{ips[0], ips[0], ips[0]}
	n.dial = func(context.Context, string, string) (net.Conn, error) { dials.Add(1); return nil, io.ErrClosedPipe }
	if p := n.measure(t.Context(), "example.com"); p.Error != "tcp" || dials.Load() != 2 {
		t.Fatal("unbounded dial attempts", p, dials.Load())
	}
}

type agentReleaseStub struct{}

func (agentReleaseStub) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != "https://api.github.com/repos/A1me7n/MMPanel/releases/latest" || req.Header.Get("Authorization") != "" {
		return nil, io.ErrClosedPipe
	}
	data := `{"tag_name":"v0.22.0","assets":[{"name":"mmpanel-linux-arm64","digest":"sha256:` + strings.Repeat("a", 64) + `","size":30000000,"id":18,"state":"uploaded"}]}`
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
}

func agentOpsConnect(t *testing.T, c *testClient, base, token string, id int64, hello msgIn) *websocket.Conn {
	t.Helper()
	before := c.app.hub.Get(id)
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(base, "http")+"/agent/ws", http.Header{"Authorization": {"Bearer " + token}})
	if err != nil {
		t.Fatal(err)
	}
	hello.Type = "hello"
	if err := ws.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}
	if hello.AgentOps != nil && hello.AgentOps.Trial && !hello.MonitorOnly {
		_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
		var ack msgOut
		if ws.ReadJSON(&ack) != nil || ack.Type != "agent-ready" {
			t.Fatal("missing trial acknowledgement")
		}
		_ = ws.SetReadDeadline(time.Time{})
	}
	deadline := time.Now().Add(2 * time.Second)
	for c.app.hub.Get(id) == before || c.app.hub.Get(id) == nil {
		if time.Now().After(deadline) {
			t.Fatal("no Agent connection")
		}
		time.Sleep(time.Millisecond)
	}
	conn := c.app.hub.Get(id)
	t.Cleanup(func() {
		ws.Close()
		end := time.Now().Add(2 * time.Second)
		for c.app.hub.Get(id) == conn && time.Now().Before(end) {
			time.Sleep(time.Millisecond)
		}
	})
	return ws
}

func TestAgentOperationsAPI(t *testing.T) {
	c := newTestClient(t)
	c.app.hub.ops.source.Transport = agentReleaseStub{}
	s, err := c.app.st.CreateServer("test", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(c.app)
	t.Cleanup(ts.Close)
	const path = "/api/agent-ops"
	upgrade := fmt.Sprintf("/api/servers/%d/agent-update/", s.ID)
	const origin = "https://panel.example"
	submit := func(path string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", origin+path, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.AddCookie(c.session)
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, r)
		if rec.Code != status {
			t.Fatalf("%s got %d want %d: %s", path, rec.Code, status, rec.Body)
		}
		return rec
	}
	sources := map[string]any{"ids": []int64{s.ID}}
	c.request("GET", path, nil, 401)
	c.request("PUT", path+"/quality", sources, 401)
	c.request("POST", upgrade+"apply", nil, 401)
	c.login()
	c.request("PUT", path+"/quality", sources, 409)
	c.request("POST", upgrade+"check", nil, 409)
	hello := msgIn{MonitorOnly: true, Version: "0.21.0", AgentOps: &AgentCapabilities{Panel: "example.com", Arch: "arm64", Upgrade: true}}
	agentOpsConnect(t, c, ts.URL, s.Token, s.ID, hello)
	c.request("PUT", path+"/quality", sources, 409)
	c.request("POST", upgrade+"check", struct{}{}, 409)
	submit(upgrade+"apply", struct{}{}, 409)
	hello.MonitorOnly = false
	ws := agentOpsConnect(t, c, ts.URL, s.Token, s.ID, hello)
	c.request("PUT", path+"/quality", map[string]any{"ids": []int64{s.ID, s.ID}}, 400)
	c.request("PUT", path+"/quality", sources, 200)
	c.request("POST", path+"/quality/run", map[string]any{"target": "127.0.0.1:22"}, 400)
	received := make(chan msgOut, 4)
	go func() {
		for {
			var out msgOut
			if ws.ReadJSON(&out) != nil {
				return
			}
			received <- out
			resp := msgIn{Type: "result", ID: out.ID, OK: true}
			if out.Type == "agent-probe" {
				resp.Timing = &PanelTiming{TCP: 8, Total: 19, Status: 200}
			}
			if ws.WriteJSON(resp) != nil {
				return
			}
		}
	}()
	c.request("POST", path+"/quality/run", struct{}{}, 200)
	if p := <-received; p.Type != "agent-probe" || p.Domain != "" || len(p.Ports) != 0 {
		t.Fatalf("bad request: %+v", p)
	}
	c.request("POST", path+"/quality/run", struct{}{}, 200)
	info := c.request("GET", path, nil, 200).Body.String()
	if strings.Contains(info, s.Token) || !strings.Contains(info, `"total_ms":19`) || len(received) != 0 {
		t.Fatal("invalid quality data or repeated command")
	}
	c.request("POST", upgrade+"check", map[string]string{"url": "invalid"}, 400)
	insecure := c.request("POST", upgrade+"check", struct{}{}, 200)
	if strings.Contains(insecure.Body.String(), `"id":`) || !strings.Contains(insecure.Body.String(), `"available":true`) {
		t.Fatal("HTTP should only show release information")
	}
	preview := submit(upgrade+"check", struct{}{}, 200)
	var plan struct{ ID string }
	if json.Unmarshal(preview.Body.Bytes(), &plan) != nil || plan.ID == "" {
		t.Fatal("no approved release")
	}
	req := map[string]string{"id": plan.ID, "password": "bad"}
	for _, tc := range []struct{ base, header string }{
		{"http://panel.example", "http://panel.example"},
		{"http://panel.example", origin},
		{origin, ""},
		{origin, "https://elsewhere.example"},
	} {
		r := httptest.NewRequest("POST", tc.base+upgrade+"apply", strings.NewReader("invalid JSON"))
		r.Header.Set("Origin", tc.header)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.AddCookie(c.session)
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, r)
		if rec.Code != 403 {
			t.Fatalf("untrusted request reached decoder: %v %v", tc, rec.Code)
		}
	}
	submit(upgrade+"apply", req, 403)
	req["password"] = c.password
	original := c.session
	c.login()
	submit(upgrade+"apply", req, 409)
	c.session = original
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	submit(upgrade+"apply", req, 403)
	req["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	submit(upgrade+"apply", req, 200)
	submit(upgrade+"apply", req, 409)
	select {
	case out := <-received:
		if out.Type != "agent-upgrade" || out.Upgrade == nil || out.Upgrade.Version != "0.22.0" || out.Upgrade.Digest != strings.Repeat("a", 64) {
			t.Fatalf("bad upgrade envelope: %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Agent not notified")
	}
	deadline := time.Now().Add(3 * time.Second)
	for c.app.hub.ops.job(s.ID).State != "restarting" {
		if time.Now().After(deadline) {
			t.Fatal("staging was not accepted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	hello.Version = "0.22.0"
	hello.AgentOps.Trial = true
	next := agentOpsConnect(t, c, ts.URL, s.Token, s.ID, hello)
	next.SetReadDeadline(deadline)
	var check msgOut
	if next.ReadJSON(&check) != nil || check.Type != "status" {
		t.Fatal("missing liveness check")
	}
	if err := next.WriteJSON(msgIn{ID: check.ID, Type: "status", OK: true}); err != nil {
		t.Fatal(err)
	}
	for c.app.hub.ops.job(s.ID).State != "verified" {
		if time.Now().After(deadline) {
			t.Fatal("reconnect was not verified")
		}
		time.Sleep(5 * time.Millisecond)
	}
	submit(upgrade+"apply", req, 409)
	c.request("PUT", path+"/quality", map[string]any{"ids": []int64{}}, 200)
	if strings.Contains(c.request("GET", path, nil, 200).Body.String(), "total_ms") {
		t.Fatal("stale history")
	}
}

func TestAgentQualityRetention(t *testing.T) {
	c := newTestClient(t)
	now := time.Now()
	q := qualitySet{1: {Panel: "example.com", History: []qualitySample{
		{At: now.Add(-25 * time.Hour).Unix()},
		{At: now.Unix()},
		{At: now.Add(time.Hour).Unix()},
	}}}
	if err := c.app.saveAgentQuality(q); err != nil {
		t.Fatal(err)
	}
	got, err := c.app.readAgentQuality(now)
	if err != nil || len(got[1].History) != 1 {
		t.Fatal("retention", err)
	}
}
