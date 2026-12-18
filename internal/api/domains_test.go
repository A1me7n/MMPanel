package api

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestSubscriptionOnlyHostAndCertificate(t *testing.T) {
	c := newTestClient(t)
	c.login()
	const panel = "panel.example.test"
	const host = "links.example.test"
	const address = "https://links.example.test:8443"
	const path = "/api/subscriptions/base-url"
	for name, san := range map[string]string{"panel": panel, "links": host} {
		chain, key := localCertPair(t, san, time.Hour)
		c.request("POST", "/api/certs", map[string]string{"name": name, "cert_pem": chain, "key_pem": key}, 200)
	}
	cert, err := c.app.st.GetCertByName("links")
	if err != nil || cert == nil {
		t.Fatal("missing test subscription certificate")
	}
	deletePath := fmt.Sprintf("/api/certs/%d", cert.ID)
	set := func(base, name string, only bool, status int) {
		t.Helper()
		c.request("PUT", path, map[string]any{"base_url": base, "subscription_tls_cert": name, "subscription_only": only}, status)
	}
	panelSettings := func(hostname, alias string, status int) {
		t.Helper()
		c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": "https://" + hostname, "tls_cert_name": alias}, status)
	}
	// Independent SNI certificates require the panel's own TLS listener.
	set(address, "links", true, 400)
	panelSettings(panel, "panel", 200)
	set("http://"+host, "", true, 400)
	set("https://"+panel, "", true, 400)
	set(address, "unknown", true, 400)
	set(address, "panel", true, 400)
	if c.app.st.GetSetting(subHostKey) != "" || c.app.st.GetSetting(subCertKey) != "" {
		t.Fatal("invalid host or mismatched certificate left a partial binding")
	}
	s := subResponse(t, c.request("POST", "/api/subscriptions", map[string]string{"name": "devices"}, 200).Body.Bytes())
	link := "/sub/" + s.Token + "?format=singbox"
	set(address, "links", true, 200)
	c.request("DELETE", deletePath, nil, 409)
	panelSettings(host, "links", 400)
	panelSettings(panel, "", 400)
	c.request("PUT", path, map[string]string{"base_url": "https://other.example.test"}, 409)
	set(address, "panel", true, 400)
	if c.app.CertificateName("LINKS.example.test.", "fallback") != "links" || c.app.CertificateName(panel, "fallback") != "panel" || c.app.CertificateName("other.example.test", "fallback") != "panel" {
		t.Fatal("incorrect TLS certificate selection")
	}
	status := func(hostHeader, sni, route string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", route, nil)
		r.Host = hostHeader
		if sni != "" {
			r.TLS = &tls.ConnectionState{ServerName: sni}
		}
		r.AddCookie(c.session)
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("Host=%q SNI=%q returned %d, want %d", hostHeader, sni, w.Code, want)
		}
		if route == link && !strings.Contains(w.Body.String(), "outbounds") {
			t.Fatal("subscription returned non-client content")
		}
	}
	// Either Host or SNI identifies the subscription-only origin, even with
	// an existing admin session and a distinct reverse proxy upstream host.
	for _, pair := range [][2]string{{"LiNks.example.test.:8443", ""}, {host, panel}, {panel, "LINKS.example.test."}, {host, host}} {
		status(pair[0], pair[1], link, 200)
		for _, route := range []string{"/", "/assets/app.js", "/api/domains", "/agent/ws", "/agent.sh", "/bin/mmpanel", "/subscriptions"} {
			status(pair[0], pair[1], route, 404)
		}
	}
	status(panel, panel, "/api/domains", 200)
	status("more."+host, panel, "/", 200)
	info := c.request("GET", "/api/domains", nil, 200).Body.String()
	if !strings.Contains(info, `"subscription_only":true`) || !strings.Contains(info, `"subscription_tls_cert":"links"`) {
		t.Fatal("binding missing from domain metadata")
	}
	c.app.subscriptionHost.Store(nil)
	c.app.loadSubscriptionHost()
	status(host, "", "/api/domains", 404)
	set(address, "", false, 200)
	status(host, host, "/api/domains", 200)
	status(host, host, link, 200)
	if c.app.st.GetSetting(subHostKey) != "" || c.app.st.GetSetting(subCertKey) != "" || c.app.CertificateName(host, "fallback") != "panel" {
		t.Fatal("disabled subscription-only mode left a stale TLS or host binding")
	}
	c.request("DELETE", deletePath, nil, 200)
	c.request("PUT", path, map[string]string{"base_url": ""}, 200)
	panelSettings(panel, "", 200)
	if c.app.CertificateName(panel, "fallback") != "fallback" {
		t.Fatal("missing default TLS fallback")
	}
}

func TestWireGuardSubscriptionEndpoint(t *testing.T) {
	c := newTestClient(t)
	c.login()
	server, err := c.app.st.CreateServer("edge", "192.0.2.18")
	if err != nil {
		t.Fatal(err)
	}
	const host = "vpn.example.test"
	c.request("PUT", fmt.Sprintf("/api/servers/%d/domain", server.ID), map[string]string{"domain": host}, 200)
	c.request("POST", "/api/inbounds", map[string]any{"server_id": server.ID, "protocol": "wireguard", "port": 51820, "name": "vpn"}, 200)
	nodes, err := c.app.st.ListInbounds(server.ID)
	if err != nil || len(nodes) != 1 {
		t.Fatal("WireGuard node not saved")
	}
	var keys map[string]string
	if err := json.Unmarshal([]byte(nodes[0].Params), &keys); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"private_key", "public_key", "client_private_key", "server_public_key"} {
		b, err := base64.StdEncoding.DecodeString(keys[field])
		if err != nil || len(b) != 32 || !strings.HasSuffix(keys[field], "=") {
			t.Fatalf("%s must be 32 bytes in padded standard base64", field)
		}
	}
	plan, err := c.app.serverConfig(server.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := plan.wireguard["wg-vpn"]
	if !strings.Contains(cfg, "PrivateKey = "+keys["private_key"]) || !strings.Contains(cfg, "PublicKey = "+keys["public_key"]) || strings.Contains(cfg, keys["client_private_key"]) {
		t.Fatal("incorrect WireGuard server key placement")
	}
	s := subResponse(t, c.request("POST", "/api/subscriptions", map[string]string{"name": "daily"}, 200).Body.Bytes())
	res := c.request("GET", "/sub/"+s.Token+"?format=singbox", nil, 200)
	var config struct {
		Route     struct{ Final string }
		Outbounds []struct{ Type string }
		Endpoints []struct {
			Type, Tag  string
			PrivateKey string `json:"private_key"`
			Address    []string
			Peers      []struct {
				Address    string
				Port       int
				PublicKey  string   `json:"public_key"`
				AllowedIPs []string `json:"allowed_ips"`
			}
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config.Route.Final != "vpn" || len(config.Endpoints) != 1 || len(config.Outbounds) != 1 || config.Outbounds[0].Type != "direct" {
		t.Fatal("WireGuard must be a routed endpoint, not a legacy outbound")
	}
	ep := config.Endpoints[0]
	if ep.Type != "wireguard" || ep.Tag != "vpn" || ep.PrivateKey != keys["client_private_key"] || len(ep.Address) != 1 || ep.Address[0] != keys["target"] || len(ep.Peers) != 1 {
		t.Fatal("invalid client endpoint")
	}
	peer := ep.Peers[0]
	if peer.Address != host || peer.Port != 51820 || peer.PublicKey != keys["server_public_key"] || len(peer.AllowedIPs) == 0 || peer.AllowedIPs[0] != "0.0.0.0/0" || strings.Contains(res.Body.String(), keys["private_key"]) {
		t.Fatal("incorrect peer address or key exposure")
	}
	// Legacy URL-safe credentials must preserve their exact key bytes.
	raw := bytes.Repeat([]byte{0xff, 0xfb}, 16)
	for _, field := range []string{"private_key", "public_key", "client_private_key", "server_public_key"} {
		keys[field] = base64.RawURLEncoding.EncodeToString(raw)
	}
	b, _ := json.Marshal(keys)
	nodes[0].Params = string(b)
	spec := buildSpec(nodes[0])
	for _, key := range []string{spec.PrivateKey, spec.PublicKey, spec.ClientPrivateKey, spec.ServerPublicKey} {
		if key != base64.StdEncoding.EncodeToString(raw) {
			t.Fatal("legacy key bytes changed during conversion")
		}
	}
}

func TestIndependentDomains(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/domains", nil, 401)
	c.request("PUT", "/api/domains/panel", nil, 401)
	c.request("PUT", "/api/servers/1/domain", nil, 401)
	c.login()
	st := c.app.st
	srv, err := st.CreateServer("Tokyo", "192.0.2.80")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/servers/%d", srv.ID)
	for _, bad := range []string{"http://panel.example.test", "https://example.test/nested", "https://example.test/?token=x", "https://x'bad.test", "https://user:pw@example.test", "https://127.0.0.1:99999", "https://*.example.test", "https://x\n.test"} {
		c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": bad}, 400)
	}
	pem, key := localCertPair(t, "panel.example.test", time.Hour)
	if err := st.UpsertCert(&store.Cert{Name: "tls", CertPEM: pem, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	setPanel := func(origin string, status int) {
		c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": origin, "tls_cert_name": "tls"}, status)
	}
	setPanel("https://other.example.test", 400)
	if st.GetSetting(panelBaseKey) != "" || st.GetSetting("tls_cert_name") != "" {
		t.Fatal("partially applied invalid origin")
	}
	setPanel("https://panel.example.test:8443/", 200)
	c.request("PUT", "/api/subscriptions/base-url", map[string]string{"base_url": "https://sub.example.test/prefix"}, 200)
	c.request("POST", "/api/subscriptions", map[string]string{"name": "test"}, 200)
	info := c.request("GET", "/api/domains", nil, 200).Body.String()
	if !strings.Contains(info, "https://sub.example.test/prefix") || strings.Contains(info, "token") || strings.Contains(info, "PRIVATE KEY") {
		t.Fatal("domain metadata incorrect")
	}
	install := c.request("GET", base+"/install", nil, 200).Body.String()
	if !strings.Contains(install, "https://panel.example.test:8443/agent.sh") || strings.Contains(install, "sub.example.test") {
		t.Fatal("install command did not use panel origin")
	}
	for _, bad := range []string{"*.example.test", "https://hk.example.test", "hk.example.test:123", "example.test/sub", "..bad", "bad_name.test"} {
		c.request("PUT", base+"/domain", map[string]string{"domain": bad}, 400)
	}
	c.request("PUT", "/api/servers/999/domain", map[string]string{"domain": "hk.example.test"}, 404)
	in, err := st.CreateInbound(&store.Inbound{ServerID: srv.ID, Name: "lab", Protocol: "vless", Transport: "ws", Port: 9000, Security: "tls", Params: `{"uuid":"lab"}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	record := func() {
		t.Helper()
		plan, err := c.app.serverConfig(srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		d := plan.snapshot
		d.AppliedAt = 1234
		if err := st.RecordDeployment(srv.ID, store.DeploymentReceipt{At: d.AppliedAt, OK: true, Version: d.Version}, &d); err != nil {
			t.Fatal(err)
		}
	}
	record()
	check := func(live bool, want string) {
		t.Helper()
		pub, err := c.app.publishSub(&store.Subscription{InboundIDs: "[]", DeployedOnly: live}, "singbox")
		if err != nil || len(pub.Entries) != 1 || pub.Entries[0].Addr != want || pub.Entries[0].Spec.SNI != want {
			t.Fatalf("unexpected address or TLS server name, expected %s", want)
		}
	}
	c.request("PUT", base+"/domain", map[string]string{"domain": "HK.example.test."}, 200)
	c.request("PUT", base+"/meta", map[string]string{"group": "Main"}, 200)
	rec := c.request("GET", "/api/monitor", nil, 200)
	if !strings.Contains(rec.Body.String(), srv.Address) || !strings.Contains(rec.Body.String(), "hk.example.test") {
		t.Fatal("lost machine address or node domain")
	}
	check(true, srv.Address)
	check(false, "hk.example.test")
	record()
	check(true, "hk.example.test")
	c.request("PUT", base+"/domain", map[string]string{"domain": ""}, 200)
	check(true, "hk.example.test")
	check(false, srv.Address)
	in.Params = `{"sni":"alternate.example.test"}`
	if nodeSpec(*in, srv.Address).SNI != "alternate.example.test" {
		t.Fatal("overrode explicit SNI")
	}
}

func TestGeneratedCredentialsAndTLS(t *testing.T) {
	for method, want := range map[string]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, "2022-blake3-chacha20-poly1305": 32} {
		p := fillDefaults(&inboundReq{Protocol: "shadowsocks", Params: map[string]any{"method": method}})
		b, err := base64.StdEncoding.DecodeString(p["password"].(string))
		if err != nil || len(b) != want {
			t.Fatal("bad generated key", method)
		}
	}
	c := newTestClient(t)
	c.login()
	c.request("POST", "/api/servers", map[string]string{"name": "test", "address": "test.example.test"}, 200)
	c.request("POST", "/api/inbounds", map[string]any{"server_id": 1, "protocol": "anytls", "name": "node", "port": 8443}, 200)
	s := subResponse(t, c.request("POST", "/api/subscriptions", map[string]string{"name": "test"}, 200).Body.Bytes())
	resp := c.request("GET", "/sub/"+s.Token+"?format=singbox", nil, 200)
	var config struct {
		Route     struct{ Final string }
		Outbounds []struct {
			TLS struct {
				Insecure bool
				Name     string `json:"server_name"`
			}
		}
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &config); err != nil || config.Route.Final != "node" || len(config.Outbounds) != 2 || config.Outbounds[0].TLS.Insecure || config.Outbounds[0].TLS.Name != "test.example.test" {
		t.Fatal("wrong client defaults")
	}
}
