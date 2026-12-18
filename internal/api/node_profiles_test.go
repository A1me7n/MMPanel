package api

import (
	"encoding/json"
	"strings"
	"testing"

	"mmpanel/internal/store"
)

func TestRecommendedTransports(t *testing.T) {
	c := newTestClient(t)
	c.login()
	s, err := c.app.st.CreateServer("Example", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct{ protocol, transport, security, core, flow string }{
		{"vless", "tcp", "reality", "xray", "xtls-rprx-vision"},
		{"vless", "xhttp", "reality", "xray", ""},
		{"vless", "ws", "tls", "xray", ""},
		{"trojan", "tcp", "tls", "xray", ""},
		{"hysteria2", "tcp", "tls", "sing-box", ""},
	} {
		resp := c.request("POST", "/api/inbounds", map[string]any{
			"server_id": s.ID, "port": 24443 + i, "protocol": tc.protocol,
			"transport": tc.transport, "security": tc.security,
		}, 200)
		var result struct{ Data store.Inbound }
		if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		sp := nodeSpec(result.Data, s.Address)
		if sp.Flow != tc.flow || result.Data.Core != tc.core || sp.Transport != tc.transport || sp.Security != tc.security {
			t.Errorf("wrong defaults for %s/%s", tc.protocol, tc.transport)
		}
		if tc.transport == "xhttp" && (!strings.HasPrefix(sp.Path, "/") || len(sp.Path) < 4) {
			t.Error("missing generated XHTTP path")
		}
		if tc.security == "reality" && (sp.UUID == "" || sp.PublicKey == "" || sp.PrivateKey == "") {
			t.Error("missing generated REALITY credentials")
		}
	}
}

func TestPortConflict(t *testing.T) {
	nodes := []store.Inbound{{Name: "a", Protocol: "vless", Port: 443}, {Name: "b", Protocol: "hysteria2", Port: 443}}
	if portConflict(nodes) != "" {
		t.Fatal("different networks can reuse the same port")
	}
	for _, p := range []string{"socks", "shadowsocks", "tuic", "wireguard"} {
		nodes[0].Protocol = p
		if !strings.Contains(portConflict(nodes), "UDP 443") {
			t.Errorf("UDP collision missed for %s", p)
		}
	}
	nodes[0].Protocol = "trojan"
	nodes[1].Protocol = "vless"
	if !strings.Contains(portConflict(nodes), "TCP 443") {
		t.Fatal("TCP collision missed")
	}
}

func TestShadowTLSBackend(t *testing.T) {
	node := store.Inbound{Enabled: true, Protocol: "shadowtls", Name: "wrapped", Port: 443}
	procs := buildExtProcs([]store.Inbound{node}, nil)
	if len(procs) != 2 || !strings.Contains(procs[0].Conf, "listen = 127.0.0.1:444\n") {
		t.Fatal("Snell behind ShadowTLS must only listen on loopback")
	}
	if !strings.Contains(portConflict([]store.Inbound{node, {Port: 444, Protocol: "trojan"}}), "TCP 444") {
		t.Fatal("missing backend port reservation")
	}
	node.Port = 65535
	if portConflict([]store.Inbound{node}) == "" {
		t.Fatal("invalid backend port")
	}
}
