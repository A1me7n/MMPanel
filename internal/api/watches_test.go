package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestWatchTransitionHistoryAndEdits(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/watches", nil, 401)
	c.request("GET", "/api/watches/preview", nil, 401)
	c.request("GET", "/status", nil, 404)
	c.login()
	cfg := watchConfig{Name: "内部服务", Kind: "panel", Interval: 60, Timeout: 5}
	c.request("POST", "/api/watches", cfg, 200)
	read := func() watchItem {
		rows, err := c.app.readWatches()
		if err != nil || len(rows) != 1 {
			t.Fatal("watch missing", err)
		}
		return rows[0]
	}
	start := time.Now().Unix() - 480
	for i, step := range []struct {
		result watchResult
		notify bool
	}{
		{watchFailure("连接异常"), false}, {watchFailure("连接异常"), true},
		{watchFailure("连接异常"), false}, {watchUnknown("待确认"), false},
		{watchSuccess("已响应"), true}, {watchSuccess("已响应"), false},
	} {
		msg, err := c.app.commitWatch(read(), step.result, start+int64(i)*60)
		if (msg != "") != step.notify || err != nil {
			t.Fatalf("transition %d: %q %v", i, msg, err)
		}
	}
	var summary struct {
		Data      []watchItem
		Incidents []watchIncident
	}
	if json.Unmarshal(c.request("GET", "/api/watches", nil, 200).Body.Bytes(), &summary) != nil || len(summary.Incidents) != 1 || summary.Incidents[0].Started != start || summary.Incidents[0].Ended != start+240 {
		t.Fatal("wrong incident lifetime")
	}
	var ok, bad, unknown int
	for _, h := range summary.Data[0].Hours {
		ok += h.Good
		bad += h.Bad
		unknown += h.Uncertain
	}
	if ok != 2 || bad != 3 || unknown != 1 {
		t.Fatal("unknown counts as failure or history missing")
	}
	stale := read()
	cfg.Paused = true
	c.request("PUT", "/api/watches/1", cfg, 200)
	if _, err := c.app.commitWatch(stale, watchFailure("旧检查"), start+420); err == nil {
		t.Fatal("stale check overwrote edit")
	}
	c.request("POST", "/api/watches/1/run", nil, 409)
	c.request("DELETE", "/api/watches/1", nil, 200)
	c.request("POST", "/api/watches/1/run", nil, 404)
	var count int
	if c.app.st.DB().QueryRow("SELECT count(*) FROM watch_hours").Scan(&count) != nil || count != 0 {
		t.Fatal("orphan history")
	}
}

func TestWatchPublicIsolationAndTunnel(t *testing.T) {
	lab := newTunnelLab(t)
	c := lab.client
	lab.create()
	lab.status = "healthy"
	for _, k := range []string{"panel", "sub", "status"} {
		c.request("POST", tunnelAPI+"/apply", lab.change(k, k+".example.test", "bind", 200), 200)
	}
	state := c.app.tunnel.Load()
	if !state.matchesConfig(lab.cfg) || len(state.Bindings) != 3 || len(state.rules()) != 4 {
		t.Fatal("routes overwritten")
	}
	c.request("POST", "/api/watches", watchConfig{Name: "private-watch", Kind: "panel", Interval: 60, Timeout: 5}, 200)
	c.request("POST", "/api/servers", map[string]any{"name": "private-server", "address": "192.0.2.10"}, 200)
	cfg := statusConfig{Enabled: true, Title: "服务状态", Items: []statusSelection{{"watch", 1, "192.0.2.10"}, {"server", 1, "亚洲线路"}}}
	c.request("PUT", "/api/watches/status", cfg, 400)
	cfg.Items[0].Alias = "入口"
	c.request("PUT", "/api/watches/status", cfg, 200)
	c.request("GET", "/status", nil, 404)
	c.request("GET", "/api/public/status", nil, 404)
	c.request("GET", "/api/watches/preview", nil, 200)
	run := func(host, method, path string, code int) {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		r.RemoteAddr = "127.0.0.1:2244"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("CF-Connecting-IP", "192.0.2.25")
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("public %s %s: %d want %d", method, path, w.Code, code)
		}
		body := w.Body.String()
		if code == 200 && (!strings.Contains(body, "亚洲线路") || !strings.Contains(body, "入口")) {
			t.Fatal("missing public alias")
		}
		for _, secret := range []string{"private-server", "private-watch", "192.0.2.10", "fake-test-secret", "/api/login", "/agent/ws", "subscription", "token"} {
			if strings.Contains(body, secret) {
				t.Fatal("unredacted public response")
			}
		}
	}
	for _, host := range []string{"status.example.test", state.originHost("status")} {
		run(host, "GET", "/", 200)
		run(host, "GET", "/api/public/status", 200)
		run(host, "POST", "/api/login", 404)
		for _, path := range []string{"/api/me", "/agent/ws", "/status", "/api/watches", "/sub/health", "/assets/app.js", "/api/../api/login", "/%2f"} {
			run(host, "GET", path, 404)
		}
	}
	run(state.originHost("sub"), "GET", "/sub/health", 204)
	run(state.originHost("sub"), "GET", "/api/public/status", 404)
	cfg.Enabled = false
	c.request("PUT", "/api/watches/status", cfg, 200)
	run(state.originHost("status"), "GET", "/", 404)
	c.request("POST", tunnelAPI+"/apply", lab.change("status", "status.example.test", "unbind", 200), 200)
	if c.app.publishedURL("status") != "" || len(c.app.tunnel.Load().Bindings) != 2 {
		t.Fatal("unbind damaged other routes")
	}
	run(state.originHost("status"), "GET", "/", 404)
}

func TestWatchPublicNetworkAndEntry(t *testing.T) {
	const marker = "0123456789abcdef"
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("credential forwarded")
		}
		switch r.URL.Path {
		case "/ok":
			fmt.Fprint(w, "live")
		case "/health":
			watchEntry(w, r)
		case "/redirect":
			http.Redirect(w, r, "/ok", 302)
		default:
			w.WriteHeader(204)
		}
	}))
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	n := sourceNetwork{roots: roots, lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}, dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "8.8.8.8:443" {
			t.Error("unpinned connection")
		}
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}}
	for _, test := range []struct{ path, contains, expect, marker, state string }{
		{"/ok", "live", "2xx", "", "up"}, {"/ok", "missing", "2xx", "", "down"},
		{"/health", "", "204", marker, "up"}, {"/wrong", "", "204", marker, "down"},
		{"/redirect", "", "2xx", "", "down"}, {"/redirect", "", "2xx,302", "", "up"},
	} {
		cfg := watchConfig{URL: "https://example.com" + test.path, Method: "GET", Expect: test.expect, Contains: test.contains}
		if got := cfg.probeHTTP(t.Context(), n, test.marker); got.State != test.state {
			t.Fatalf("%v : %v", test, got)
		}
	}
	for _, raw := range []string{"https://localhost/", "http://127.0.0.1", "http://10.0.0.2", "http://[::1]", "https://x@example.com", "https://example.com:22", "https://example.com?secret=1", "file:///etc/hosts"} {
		cfg := watchConfig{URL: raw, Method: "GET"}
		if cfg.validateHTTP() == nil {
			t.Fatalf("invalid address accepted: %s", raw)
		}
	}
	n.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	cfg := watchConfig{URL: "https://example.com", Method: "GET"}
	if result := cfg.probeHTTP(t.Context(), n, ""); result.State != "unknown" {
		t.Fatal("local DNS answer was used")
	}
}

func TestWatchSubscriptionAndDraftNode(t *testing.T) {
	c := newTestClient(t)
	c.login()
	c.request("POST", "/api/servers", map[string]any{"name": "test", "address": "edge.example.test"}, 200)
	c.request("POST", "/api/inbounds", map[string]any{"name": "draft", "server_id": 1, "protocol": "vless", "port": 8443}, 200)
	c.request("POST", "/api/subscriptions", map[string]any{"name": "links", "inbound_ids": []int{1}}, 200)
	for _, format := range []string{"v2ray", "clash", "singbox"} {
		cfg := watchConfig{Name: "本地生成", Kind: "subscription", Target: 1, Format: format, Timeout: 5, Interval: 60}
		if got := c.app.probeWatch(t.Context(), cfg); got.State != "up" || !strings.Contains(got.Detail, "1 个节点") {
			t.Fatalf("export %s: %+v", format, got)
		}
	}
	if got := c.app.probeNode(t.Context(), 1); got.State != "unknown" {
		t.Fatal("an undeployed draft must not be contacted")
	}
	cfg := watchConfig{Name: "定时体检", Kind: "node", Target: 1, Timeout: 40, Interval: 300}
	c.request("POST", "/api/watches", cfg, 200)
	if !c.app.diagnostics.start(1) {
		t.Fatal("diagnostic lock")
	}
	c.request("POST", "/api/watches/1/run", nil, 429)
	c.app.diagnostics.end(1)
	items, err := c.app.readWatches()
	if err != nil || len(items) != 1 || items[0].Checked != 0 {
		t.Fatal("busy diagnostic incorrectly counted")
	}
	c.request("POST", "/api/watches/1/run", nil, 200)
	c.request("DELETE", "/api/subscriptions/1", nil, 200)
	if got := c.app.probeSubscription(watchConfig{Target: 1, Format: "v2ray"}); got.State != "unknown" {
		t.Fatal("deleted subscription claimed healthy")
	}
}

func TestWatchNotificationRedaction(t *testing.T) {
	c := newTestClient(t)
	c.login()
	const url = "https://open.feishu.cn/open-apis/bot/v2/hook/secret-id"
	c.request("PUT", "/api/watches/channels", map[string]string{"feishu": url}, 403)
	put := func(body map[string]string, status int) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("PUT", "https://panel.example.com/api/watches/channels", strings.NewReader(string(raw)))
		req.AddCookie(c.session)
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("channel HTTP %d want %d", w.Code, status)
		}
	}
	put(map[string]string{"feishu": url + "?wrong=1"}, 400)
	put(map[string]string{"feishu": url, "template": "v{version} {message}"}, 200)
	put(map[string]string{"wecom": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=secret-other"}, 200)
	if strings.Contains(c.request("GET", "/api/watches/channels", nil, 200).Body.String(), "secret") {
		t.Fatal("leaked webhook")
	}
	cfg := c.app.channels()
	if cfg.Feishu != url || cfg.format("ok") != "v"+Version+" ok" {
		t.Fatal("partial update cleared credentials")
	}
	for _, k := range []string{"feishu", "wecom"} {
		if r, err := cfg.request(t.Context(), k, "test"); err != nil || r.Method != "POST" {
			t.Fatal("invalid channel")
		}
	}
	if !channelAccepted("feishu", strings.NewReader(`{"code":0}`)) || !channelAccepted("wecom", strings.NewReader(`{"errcode":0}`)) || channelAccepted("wecom", strings.NewReader(`{"errcode":400}`)) || channelAccepted("resend", strings.NewReader(`{}`)) {
		t.Fatal("bad provider acknowledgement")
	}
}
