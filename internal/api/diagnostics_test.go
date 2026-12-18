package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

func TestWebSocketHostDefault(t *testing.T) {
	in := store.Inbound{Protocol: "vless", Security: "tls", Transport: "ws"}
	for params, want := range map[string]string{
		"{}":                         "ws.example.test",
		`{"sni":"tls.example.test"}`: "tls.example.test",
		`{"sni":"tls.example.test","host":"edge.example.test"}`: "edge.example.test",
	} {
		in.Params = params
		spec := nodeSpec(in, "ws.example.test")
		if spec.Host != want {
			t.Fatalf("wrong HTTP host %q", spec.Host)
		}
		_, out := probeOutbound(spec, "93.184.216.34")
		data, _ := json.Marshal(out)
		if !strings.Contains(string(data), `"Host":"`+want+`"`) {
			t.Fatal("dial pin lost original WebSocket Host")
		}
	}
}

func TestDiagnosticGuards(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "[::1]", "::ffff:127.0.0.1", "169.254.169.254", "10.2.3.4", "172.16.0.1", "fc00::1", "100.64.1.2", "0.0.0.0", "198.18.0.1", "192.168.1.5", "https://example.test/x", "a.test:443"} {
		if len(resolveEndpoint(context.Background(), host, "").ips) > 0 {
			t.Fatalf("unexpected dial address %s", host)
		}
	}
	if !eligibleEndpoint(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("public address rejected")
	}
	gate := diagnosticGate{}
	if !gate.start(1) || gate.start(1) || !gate.start(2) || gate.start(3) {
		t.Fatal("missing concurrency guard")
	}
	gate.end(1)
	if !gate.start(3) {
		t.Fatal("guard did not release")
	}
}

func TestDiagnosticSnapshotAndNoSecret(t *testing.T) {
	c := newTestClient(t)
	const path = "/api/servers/1/diagnose"
	c.request("POST", path, nil, 401)
	c.login()
	c.request("POST", path, nil, 404)
	srv, err := c.app.st.CreateServer("Demo", "127.0.0.1")
	if err != nil || srv.ID != 1 {
		t.Fatal(err)
	}
	in, err := c.app.st.CreateInbound(&store.Inbound{ServerID: 1, Enabled: true, Name: "Demo", Security: "tls", Transport: "tcp", Protocol: "trojan", Port: 20123, Params: `{"password":"do-not-return-this"}`})
	if err != nil {
		t.Fatal(err)
	}
	c.request("POST", path+"?inbound_id=invalid", nil, 400)
	c.request("POST", path+"?inbound_id=990", nil, 404)
	one := fmt.Sprintf("%s?inbound_id=%d", path, in.ID)
	if !strings.Contains(c.request("POST", one, nil, 200).Body.String(), "尚无成功部署") {
		t.Fatal("draft must not be contacted")
	}
	p, err := c.app.serverConfig(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.app.st.RecordDeployment(1, store.DeploymentReceipt{OK: true, Version: p.snapshot.Version}, &p.snapshot); err != nil {
		t.Fatal(err)
	}
	in.Port = 20124
	if err = c.app.st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	c.app.hub.Set(&agentConn{srvID: 1, monitorOnly: true})
	c.request("POST", one, nil, 409)
	c.app.hub = NewHub()
	c.app.hub.Set(&agentConn{srvID: 1})
	b := c.request("POST", one, map[string]any{"address": "example.test", "command": "not supported"}, 200).Body.String()
	for _, want := range []string{"20123", "草稿有变动", "升级完整管理", "内网"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{srv.Token, "do-not-return-this", "20124", "example.test"} {
		if strings.Contains(b, bad) {
			t.Error("response contains credentials or used draft/client input")
		}
	}
	in.Enabled = false
	if err = c.app.st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	b = c.request("POST", one, nil, 200).Body.String()
	if !strings.Contains(b, "停用或删除") || strings.Contains(b, "实际连接") {
		t.Fatal("disabled node must never run a probe")
	}
}

func TestProbeConfigIsSingleAuthenticatedClient(t *testing.T) {
	for _, transport := range []string{"tcp", "xhttp"} {
		spec := xray.InboundSpec{Protocol: "vless", Transport: transport, Security: "reality", Port: 443, UUID: "client-id", PrivateKey: "server-key", PublicKey: "public-key", ServerName: "example.test", Clients: []xray.Client{{UUID: "other-user"}}}
		core, out := probeOutbound(spec, "93.184.216.34")
		data, err := clientConfig(core, out, 23456, "random-credential")
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct{ Inbounds, Outbounds []map[string]any }
		if json.Unmarshal(data, &cfg) != nil || len(cfg.Inbounds) != 1 || len(cfg.Outbounds) != 1 || cfg.Inbounds[0]["listen"] != "127.0.0.1" {
			t.Fatal("unexpected probe listeners or routes")
		}
		for _, bad := range []string{"server-key", "other-user", "insecure", "direct"} {
			if strings.Contains(string(data), bad) {
				t.Fatal("unnecessary privilege or secret in probe config")
			}
		}
		for _, want := range []string{"93.184.216.34", "client-id", "public-key", "random-credential"} {
			if !strings.Contains(string(data), want) {
				t.Fatal("missing client setting")
			}
		}
	}
}
