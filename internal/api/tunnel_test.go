package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tunnelAPI = "/api/cf/tunnel"
const zoneName = "example.test"

type tunnelLab struct {
	client          *testClient
	cfg             json.RawMessage
	version         int
	status, account string
	records         map[string]cfRecord
	failDNS         bool
	writes          int
}

func newTunnelLab(t *testing.T) *tunnelLab {
	c := newTestClient(t)
	lab := &tunnelLab{client: c, status: "inactive", account: "acct", records: map[string]cfRecord{}}
	c.app.listener.Store(&listenerInfo{Address: "127.0.0.1:12889", Loopback: true, HTTPSCloudflare: true, HTTPSActive: true, HTTPSAddress: "0.0.0.0:2053"})
	c.login()
	if err := c.app.st.SetCFToken("fake-test-secret", "1"); err != nil {
		t.Fatal(err)
	}
	if err := c.app.st.SetSetting(panelBaseKey, "https://old.example.test"); err != nil {
		t.Fatal(err)
	}
	mockCloudflare(t, lab.serve)
	return lab
}

func (l *tunnelLab) serve(w http.ResponseWriter, r *http.Request) {
	t := l.client.t
	const tunnels = "/accounts/acct/cfd_tunnel"
	const base = tunnels + "/" + providerTunnelID
	const dns = "/zones/zone/dns_records"
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	ok := func(v any) {
		if err := json.NewEncoder(w).Encode(map[string]any{"success": true, "result": v}); err != nil {
			t.Fatal(err)
		}
	}
	if r.Method != "GET" {
		l.writes++
	}
	switch r.Method + " " + path {
	case "GET /zones":
		ok([]cfZone{{ID: "zone", Name: zoneName, Status: "active"}})
	case "GET /zones/zone":
		ok(map[string]any{"id": "zone", "account": map[string]string{"id": l.account}})
	case "POST " + tunnels, "GET " + base:
		ok(map[string]string{"id": providerTunnelID, "account_tag": "acct", "name": "mmpanel", "config_src": "cloudflare", "status": l.status})
	case "GET " + base + "/token":
		ok(providerToken("acct", providerTunnelID))
	case "PUT " + base + "/configurations":
		var req struct{ Config json.RawMessage }
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Config) == 0 {
			t.Fatal("bad config")
		}
		l.cfg = req.Config
		l.version++
		fallthrough
	case "GET " + base + "/configurations":
		ok(map[string]any{"source": "cloudflare", "tunnel_id": providerTunnelID, "version": l.version, "config": l.cfg})
	case "GET " + dns:
		rows := []cfRecord{}
		for _, rec := range l.records {
			if rec.Name == r.URL.Query().Get("name") {
				rows = append(rows, rec)
			}
		}
		ok(rows)
	default:
		if path != dns && !strings.HasPrefix(path, dns+"/") {
			t.Fatal("unexpected cloudflare path")
		}
		if l.failDNS {
			w.WriteHeader(403)
			w.Write([]byte(`{"success":false,"errors":[{"message":"provider-secret"}]}`))
			return
		}
		if path == dns+"/batch" && r.Method == "POST" {
			var req struct{ Deletes, Posts []cfRecord }
			if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Deletes) != 1 || len(req.Posts) != 1 || req.Posts[0].ID != "" {
				t.Fatal("invalid DNS batch")
			}
			prior, next := l.records[req.Deletes[0].ID], req.Posts[0]
			if prior.ID == "" || prior.Name != next.Name || prior.Type == next.Type {
				t.Fatal("unreviewed replacement")
			}
			delete(l.records, prior.ID)
			next.ID = prior.ID + "new"
			l.records[next.ID] = next
			ok(map[string]any{"deletes": []cfRecord{prior}, "posts": []cfRecord{next}})
			return
		}
		id := strings.TrimPrefix(path, dns+"/")
		if r.Method == "DELETE" {
			if _, ok := l.records[id]; !ok {
				t.Fatal("delete outside preview")
			}
			delete(l.records, id)
			ok(map[string]string{"id": id})
			return
		}
		var rec cfRecord
		if json.NewDecoder(r.Body).Decode(&rec) != nil || rec.ID != "" {
			t.Fatal("invalid DNS change")
		}
		if r.Method == "POST" && path == dns {
			id = strings.Split(rec.Name, ".")[0]
		} else {
			t.Fatal("unexpected DNS operation")
		}
		rec.ID = id
		l.records[id] = rec
		ok(rec)
	}
}

func (l *tunnelLab) create() {
	c := l.client
	c.request("POST", tunnelAPI+"/create", map[string]any{"name": "mmpanel", "zone_id": "zone", "confirm": true}, 200)
	if l.writes != 2 || !c.app.tunnel.Load().matchesConfig(l.cfg) || len(l.records) != 0 {
		c.t.Fatal("creation must start closed")
	}
}

func (l *tunnelLab) change(kind, host, action string, status int) map[string]any {
	c := l.client
	data := map[string]any{"kind": kind, "zone_id": "zone", "host": host, "action": action}
	writes := l.writes
	res := c.request("POST", tunnelAPI+"/preview", data, status)
	if l.writes != writes {
		c.t.Fatal("preview changed Cloudflare")
	}
	if status != 200 {
		return data
	}
	var p tunnelPlan
	if json.Unmarshal(res.Body.Bytes(), &p) != nil || p.Revision == "" || p.Origin != "http://127.0.0.1:12889" || p.Host != host {
		c.t.Fatal("invalid preview")
	}
	data["revision"] = p.Revision
	data["confirm"] = true
	return data
}

func TestTunnelBindingLifecycle(t *testing.T) {
	l := newTunnelLab(t)
	c := l.client
	a := c.app
	const panel = "admin.example.test"
	const sub = "sub.example.test"
	l.create()
	c.request("POST", tunnelAPI+"/create", map[string]any{"name": "new", "zone_id": "zone", "confirm": true}, 409)
	l.change("panel", panel, "bind", 409)
	l.status = "healthy"
	original := cfRecord{ID: "a1", Name: panel, Type: "A", Content: "192.0.2.11", TTL: 300}
	l.records["a1"] = original
	data := l.change("panel", panel, "bind", 200)
	c.request("POST", tunnelAPI+"/apply", data, 409)
	data["replace"] = true
	c.request("POST", tunnelAPI+"/apply", data, 200)
	if l.records["a1new"].Type != "CNAME" || !l.records["a1new"].Proxied || !a.originAllowed("old.example.test") || a.publishedURL("panel") != "https://"+panel {
		t.Fatal("old origin lost or CNAME missing")
	}
	l.change("sub", panel, "bind", 409)
	l.change("sub", "old.example.test", "bind", 409)
	data = l.change("sub", sub, "bind", 200)
	c.request("POST", tunnelAPI+"/apply", data, 200)
	c.request("POST", tunnelAPI+"/apply", data, 409)
	s := a.tunnel.Load()
	if len(s.Bindings) != 2 || a.publishedURL("sub") != "https://"+sub || !s.matchesConfig(l.cfg) || len(l.records) != 2 {
		t.Fatal("dual binding failed")
	}
	var cfg struct{ Ingress []ingressRule }
	if json.Unmarshal(l.cfg, &cfg) != nil || len(cfg.Ingress) != 3 || cfg.Ingress[1].Path != "^/sub/" || cfg.Ingress[1].OriginRequest["httpHostHeader"] != s.originHost("sub") || cfg.Ingress[2].Service != "http_status:404" {
		t.Fatal("missing subscription isolation")
	}
	c.request("PUT", "/api/domains/panel", map[string]any{"panel_url": ""}, 409)
	c.request("PUT", "/api/subscriptions/base-url", map[string]any{"base_url": ""}, 409)
	saved := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "private"}, 200).Body.Bytes())
	if got := c.request("POST", "/api/subscriptions/1/link", nil, 200).Body.String(); !strings.Contains(got, "https://"+sub+"/sub/"+saved.Token) {
		t.Fatal("generated URL ignored tunnel")
	}
	reloaded := &API{st: a.st, mux: http.NewServeMux()}
	reloaded.routes()
	if reloaded.publishedURL("sub") != a.publishedURL("sub") || reloaded.publishedURL("panel") != a.publishedURL("panel") {
		t.Fatal("restart lost binding")
	}
	l.status = "down"
	c.request("POST", tunnelAPI+"/apply", l.change("panel", panel, "unbind", 200), 200)
	original.ID = "a1newnew"
	if l.records[original.ID] != original || a.publishedURL("panel") != "https://old.example.test" || a.publishedURL("sub") == "" {
		t.Fatal("failed independent rollback")
	}
	c.request("POST", tunnelAPI+"/apply", l.change("sub", sub, "unbind", 200), 200)
	if len(l.records) != 1 || a.publishedURL("sub") != "" || len(a.tunnel.Load().Bindings) != 0 {
		t.Fatal("failed to release owned CNAME")
	}
}

func TestTunnelConflictAndRollback(t *testing.T) {
	l := newTunnelLab(t)
	l.create()
	c := l.client
	l.status = "healthy"
	const name = "sub.example.test"
	l.account = "other"
	l.change("sub", name, "bind", 409)
	l.account = "acct"
	req := l.change("sub", name, "bind", 200)
	l.version++
	c.request("POST", tunnelAPI+"/apply", req, 409)
	req = l.change("sub", name, "bind", 200)
	l.records["taken"] = cfRecord{ID: "taken", Type: "CNAME", Name: name, Content: "other.example.test", TTL: 1, Proxied: true}
	c.request("POST", tunnelAPI+"/apply", req, 409)
	if l.writes != 2 {
		t.Fatal("stale plan caused writes")
	}
	delete(l.records, "taken")
	prior := l.cfg
	l.cfg = json.RawMessage(`{"ingress":[{"hostname":"other.example.test","service":"http://127.0.0.1:9000"},{"service":"http_status:404"}]}`)
	l.change("sub", name, "bind", 409)
	l.cfg = prior
	l.failDNS = true
	bad := c.request("POST", tunnelAPI+"/apply", l.change("sub", name, "bind", 200), 502).Body.String()
	if !bytes.Equal(l.cfg, prior) || c.app.publishedURL("sub") != "" || strings.Contains(bad, "provider-secret") || !strings.Contains(bad, "恢复原路由") {
		t.Fatal("failed DNS write must restore managed config")
	}
	l.failDNS = false
	record := cfRecord{ID: "keep", Name: name, Type: "CNAME", Content: providerTunnelID + ".cfargotunnel.com", TTL: 1, Proxied: true}
	l.records["keep"] = record
	c.request("POST", tunnelAPI+"/apply", l.change("sub", name, "bind", 200), 200)
	c.request("POST", tunnelAPI+"/apply", l.change("sub", name, "unbind", 200), 200)
	if l.records["keep"] != record {
		t.Fatal("removed preexisting DNS")
	}
}

func TestTunnelOriginAndCredentialIsolation(t *testing.T) {
	l := newTunnelLab(t)
	c := l.client
	session := c.session
	c.session = nil
	c.request("GET", tunnelAPI, nil, 401)
	for _, path := range []string{"create", "token", "preview", "apply"} {
		c.request("POST", tunnelAPI+"/"+path, nil, 401)
	}
	c.session = session
	l.create()
	l.status = "healthy"
	secret := providerToken("acct", providerTunnelID)
	summary := c.request("GET", tunnelAPI, nil, 200).Body.String()
	if strings.Contains(summary, secret) || strings.Contains(summary, "fake-test-secret") || strings.Contains(summary, "account_id") {
		t.Fatal("status leaked credential or account")
	}
	c.request("POST", tunnelAPI+"/token", map[string]bool{"confirm": true}, 403)
	c.request("POST", tunnelAPI+"/apply", l.change("sub", "sub.example.test", "bind", 200), 200)
	c.request("POST", tunnelAPI+"/apply", l.change("panel", "panel.example.test", "bind", 200), 200)
	s := c.app.tunnel.Load()
	sub, panel := s.originHost("sub"), s.originHost("panel")
	run := func(method, host, path, peer, ip, scheme, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
		req.RemoteAddr = peer + ":12345"
		req.Header.Set("X-Forwarded-Proto", scheme)
		req.Header.Set("CF-Connecting-IP", ip)
		req.Header.Set("X-Forwarded-For", "203.0.113.23")
		req.AddCookie(c.session)
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("got %d for %s, want %d", rec.Code, path, code)
		}
		return rec
	}
	const local = "127.0.0.1"
	const remote = "192.0.2.25"
	for _, path := range []string{"/", "/api/me", "/agent/ws", "/sub/../api/me", "/sub/%2e%2e/api/me", "/sub/u/%2f"} {
		run("GET", sub, path, local, remote, "https", "", 404)
	}
	run("GET", panel, "/api/me", remote, remote, "https", "", 404)
	run("GET", panel, "/api/me", local, "", "https", "", 403)
	run("GET", panel, "/api/me", local, remote, "http", "", 308)
	run("GET", panel, "/api/me", local, remote, "https", "", 200)
	rec := run("POST", panel, tunnelAPI+"/token", local, remote, "https", `{"confirm":true}`, 200)
	if !strings.Contains(rec.Body.String(), secret) || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") || strings.Contains(c.app.st.GetSetting(tunnelKey), secret) {
		t.Fatal("unsafe token handling")
	}
	login, _ := json.Marshal(map[string]string{"username": "admin", "password": c.password})
	rec = run("POST", panel, "/api/login", local, remote, "https", string(login), 200)
	if len(rec.Result().Cookies()) != 1 || !rec.Result().Cookies()[0].Secure {
		t.Fatal("missing Secure cookie")
	}
	saved := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "demo"}, 200).Body.Bytes())
	run("GET", sub, "/sub/"+saved.Token, local, remote, "https", "", 200)
	for i := 0; i < subFailureLimit; i++ {
		run("GET", sub, "/sub/unknown-token", local, remote, "https", "", 404)
	}
	run("GET", sub, "/sub/unknown-token", local, remote, "https", "", 429)
	run("GET", sub, "/sub/unknown-token", local, "192.0.2.44", "https", "", 404)
	c.request("POST", tunnelAPI+"/apply", l.change("sub", "sub.example.test", "unbind", 200), 200)
	run("GET", sub, "/api/me", local, remote, "https", "", 404)
	c.request("POST", tunnelAPI+"/apply", l.change("sub", "new.example.test", "bind", 200), 200)
	run("GET", sub, "/sub/"+saved.Token, local, remote, "https", "", 404)
}
