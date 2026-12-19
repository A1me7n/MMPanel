package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestBatchDrafts(t *testing.T) {
	c := newTestClient(t)
	c.request("POST", "/api/servers/1/batch-inbounds", nil, 401)
	c.login()
	st := c.app.st
	srv, err := st.CreateServer("a", "a.example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/servers/%d", srv.ID)
	plan, err := c.app.serverConfig(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	version := plan.snapshot.Version
	save := func(items []batchItem, status int) string {
		t.Helper()
		return c.request("POST", path+"/batch-inbounds", map[string]any{"version": version, "items": items}, status).Body.String()
	}
	v := batchItem{Profile: "vision", Name: "main", Port: 24443}
	x := batchItem{Profile: "xhttp", Name: "alternate", Port: 24444}
	w := batchItem{Profile: "ws", Name: "web", Port: 8443, CertName: "site"}
	tr := batchItem{Profile: "trojan", Name: "trojan", Port: 24445, DefaultCert: true}
	h := batchItem{Profile: "hy2", Name: "udp", Port: v.Port, CertName: "site"}
	if err := st.RecordAgentMode(srv.ID, true); err != nil {
		t.Fatal(err)
	}
	save([]batchItem{v}, 409)
	if err := st.RecordAgentMode(srv.ID, false); err != nil {
		t.Fatal(err)
	}
	save([]batchItem{v, w}, 400)
	save([]batchItem{v, {Profile: "xhttp", Name: x.Name, Port: v.Port}}, 409)
	save([]batchItem{v, {Profile: "vision", Name: x.Name, Port: x.Port}}, 409)
	save([]batchItem{v, {Profile: "xhttp", Name: v.Name, Port: x.Port}}, 409)
	save([]batchItem{v, {Profile: "custom", Name: x.Name, Port: x.Port}}, 400)
	save([]batchItem{v, {Profile: "ws", Name: w.Name, Port: w.Port}}, 400)
	leaf, key := localCertPair(t, srv.Address, time.Hour)
	if err := st.UpsertCert(&store.Cert{Name: "site", Domain: srv.Address, CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	mismatch := w
	mismatch.SNI = "other.example.test"
	save([]batchItem{v, mismatch}, 400)

	// Fail the final INSERT after the first one has run. No partial group
	// may survive even when the failure is inside SQLite.
	if _, err := st.DB().Exec(`CREATE TRIGGER fail_batch BEFORE INSERT ON inbounds
		WHEN NEW.name='alternate' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	save([]batchItem{v, x}, 500)
	if _, err := st.DB().Exec("DROP TRIGGER fail_batch"); err != nil {
		t.Fatal(err)
	}
	if rows, err := st.ListInbounds(srv.ID); err != nil || len(rows) != 0 {
		t.Fatal("partial batch was saved")
	}

	items := []batchItem{v, x, w, tr, h}
	raw := save(items, 200)
	var response struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(raw), &response); err != nil || len(response.IDs) != len(items) ||
		strings.Contains(raw, "private_key") || strings.Contains(raw, "password") {
		t.Fatal("invalid draft response")
	}
	save(items, 409)
	c.request("POST", path+"/deploy?version="+version, nil, 409)
	latest, err := c.app.serverConfig(srv.ID)
	if err != nil || latest.applied != nil || latest.blocked != "" || len(latest.history) != 0 ||
		len(latest.snapshot.Inbounds) != 5 || version == latest.snapshot.Version {
		t.Fatal("expected five pending drafts")
	}
	spec := latest.snapshot.Inbounds
	for i, in := range spec {
		if in.ID != response.IDs[i] || !in.Enabled || in.Name != items[i].Name || in.ServerID != srv.ID {
			t.Fatalf("wrong draft %d", i)
		}
	}
	vision, xhttp := buildSpec(spec[0]), buildSpec(spec[1])
	if vision.Flow != "xtls-rprx-vision" || vision.UUID == "" || vision.UUID == xhttp.UUID ||
		vision.PrivateKey == "" || vision.PrivateKey == xhttp.PrivateKey || xhttp.Path == "" || xhttp.Flow != "" {
		t.Fatal("batch must use the normal per-node credential defaults")
	}
	if spec[4].Core != "sing-box" || buildSpec(spec[2]).CertName != "site" || buildSpec(spec[3]).CertName != "" {
		t.Fatal("TLS or sing-box mismatch")
	}
	version = latest.snapshot.Version
	save([]batchItem{{Profile: "xhttp", Name: "new", Port: v.Port}}, 409)
	save([]batchItem{{Profile: "xhttp", Name: "new", Port: 24448}}, 200)
}

func TestBatchCustomDrafts(t *testing.T) {
	c := newTestClient(t)
	c.login()
	srv, err := c.app.st.CreateServer("custom", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	const domain = "site.example.test"
	leaf, key := localCertPair(t, domain, time.Hour)
	if err := c.app.st.UpsertCert(&store.Cert{Name: "site", Domain: domain, CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	plan, err := c.app.serverConfig(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	save := func(items any, status int) string {
		t.Helper()
		return c.request("POST", fmt.Sprintf("/api/servers/%d/batch-inbounds", srv.ID),
			map[string]any{"version": plan.snapshot.Version, "items": items}, status).Body.String()
	}
	preset := batchItem{Profile: "vision", Name: "preset", Port: 24443}
	web := batchItem{Profile: "custom", Name: "web", Port: 24444, Protocol: "vmess", Transport: "ws", Security: "tls",
		Path: "/custom?ed=2048", Host: "Web.Example.Test", SNI: domain, CertName: "site"}
	for _, change := range []func(*batchItem){
		func(b *batchItem) { b.Profile = "ws" },
		func(b *batchItem) { b.Protocol = "unknown" },
		func(b *batchItem) { b.Protocol = "tuic" },
		func(b *batchItem) { b.Transport = "tcp" },
		func(b *batchItem) { b.Transport = "unknown" },
		func(b *batchItem) { b.Security = "none" },
		func(b *batchItem) { b.Security = "reality" },
		func(b *batchItem) { b.CertName = "" },
		func(b *batchItem) { b.DefaultCert = true },
		func(b *batchItem) { b.SNI = "wrong.example.test" },
		func(b *batchItem) { b.Path = "missing-slash" },
		func(b *batchItem) { b.Path = "/invalid%0A" },
		func(b *batchItem) { b.Path = "/bad%escape" },
		func(b *batchItem) { b.Path = "/" + strings.Repeat("x", 1024) },
		func(b *batchItem) { b.Host = "https://example.test" },
		func(b *batchItem) { b.Host = "bad\r\nHost: another.example.test" },
	} {
		bad := web
		change(&bad)
		save([]batchItem{preset, bad}, 400)
	}
	for _, field := range []string{"core", "params", "password", "uuid", "private_key"} {
		save([]any{preset, map[string]any{"profile": "custom", "name": "extra", "port": 24444,
			"protocol": "vmess", "transport": "tcp", "security": "none", field: "invalid"}}, 400)
	}
	custom := func(protocol, security string, port int) batchItem {
		return batchItem{Profile: "custom", Name: fmt.Sprintf("%s-%d", protocol, port), Port: port,
			Protocol: protocol, Transport: "tcp", Security: security, DefaultCert: security == "tls" && protocol != "shadowtls"}
	}
	shadow := custom("shadowtls", "tls", 24445)
	wg := custom("wireguard", "none", 24447)
	badName := custom("snell", "none", 24448)
	badName.Name = "unsafe name"
	save([]batchItem{shadow, badName}, 400)
	badName.Name = shadow.Name + "-snell"
	save([]batchItem{shadow, badName}, 409)
	save([]batchItem{shadow, custom("socks", "none", shadow.Port+1)}, 409)
	save([]batchItem{custom("shadowtls", "tls", 65535)}, 409)
	save([]batchItem{wg, custom("wireguard", "none", 24448)}, 409)
	save([]batchItem{wg, custom("shadowsocks", "none", wg.Port)}, 409)
	more := web
	more.Port++
	save([]batchItem{web, more}, 409)
	more.Name = "more"
	more.Port = web.Port
	save([]batchItem{web, more}, 409)

	xhttp := custom("vless", "reality", 24449)
	xhttp.Transport = "xhttp"
	same := xhttp
	same.Name, same.Port, same.Path = "second", 24450, "/second"
	items := []batchItem{
		preset, web, shadow, wg, xhttp, same, custom("trojan", "tls", 24451),
		custom("shadowsocks", "none", 24452), custom("socks", "none", 24453), custom("hysteria2", "tls", 24454),
		custom("tuic", "tls", 24455), custom("anytls", "tls", 24456), custom("snell", "none", 24457),
		custom("snell5", "none", 24458), custom("vmess", "none", 24459), custom("vless", "none", 24460),
	}
	save(append(items, custom("vmess", "none", 24461)), 400)
	if rows, err := c.app.st.ListInbounds(srv.ID); err != nil || len(rows) != 0 {
		t.Fatal("invalid mixed batch changed the draft")
	}
	raw := save(items, 200)
	if strings.Contains(raw, "password") || strings.Contains(raw, "private_key") {
		t.Fatal("batch leaked credentials")
	}
	plan, err = c.app.serverConfig(srv.ID)
	if err != nil || len(plan.snapshot.Inbounds) != 16 || plan.blocked != "" || plan.applied != nil {
		t.Fatal("mixed batch did not yield a deployable draft")
	}
	rows := plan.snapshot.Inbounds
	for i, item := range items[1:] {
		in := rows[i+1]
		if in.Protocol != item.Protocol || in.Transport != item.Transport || in.Security != item.Security || in.Name != item.Name {
			t.Fatalf("custom settings mismatch at line %d", i+2)
		}
	}
	ws := buildSpec(rows[1])
	if ws.Host != "web.example.test" || ws.Path != web.Path || ws.SNI != domain || ws.CertName != "site" {
		t.Fatal("TLS settings and web settings must both survive")
	}
	a, b := buildSpec(rows[4]), buildSpec(rows[5])
	if a.Path == "" || b.Path != same.Path || a.UUID == "" || a.UUID == b.UUID || a.PrivateKey == "" || a.PrivateKey == b.PrivateKey {
		t.Fatal("credentials or XHTTP defaults not generated independently")
	}
	if len(plan.wireguard) != 1 || len(plan.external) != 4 || plan.singbox == nil || buildSpec(rows[8]).Username == "" {
		t.Fatal("wrong core or credentials for custom nodes")
	}
	save([]batchItem{badName}, 409)
	save([]batchItem{custom("wireguard", "none", 24448)}, 409)
	// A legacy name can map to the safe name of a new systemd unit.
	legacy := newInbound(inboundReq{ServerID: srv.ID, Name: "legacy.snell", Protocol: "snell", Port: 24462})
	if _, err := c.app.st.CreateInbound(legacy); err != nil {
		t.Fatal(err)
	}
	plan, err = c.app.serverConfig(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	badName.Name = "legacy-snell"
	if !strings.Contains(save([]batchItem{badName}, 409), "服务名冲突") {
		t.Fatal("missed legacy systemd service collision")
	}
}
