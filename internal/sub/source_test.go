package sub

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"mmpanel/internal/xray"
)

const demoURI = "vless://test@demo.example.org:443?security=tls&type=ws&path=%2Fone#test"

func TestSourceText(t *testing.T) {
	plain := "# heading\r\n" + demoURI + "\r\n" + strings.Replace(demoURI, "#test", "#rename", 1) + "\nignored://invalid\n"
	for _, text := range []string{
		plain, base64.StdEncoding.EncodeToString([]byte(plain)), base64.RawURLEncoding.EncodeToString([]byte(plain)),
		"\xef\xbb\xbf" + base64.RawStdEncoding.EncodeToString([]byte(plain)),
	} {
		nodes, skipped, err := ParseSource([]byte(text))
		if err != nil || len(nodes) != 1 || skipped != 2 || nodes[0].URI != demoURI {
			t.Fatalf("list: %v nodes=%d ignored=%d", err, len(nodes), skipped)
		}
	}
	if _, _, err := ParseSource([]byte(strings.Repeat(demoURI+"\n", 257))); err != ErrSourceCount {
		t.Fatal("missing size guard")
	}
	if _, _, err := ParseSource(bytes.Repeat([]byte("X"), 2<<20+1)); err != ErrSourceFormat {
		t.Fatal("missing payload guard")
	}
	for _, raw := range []string{
		"<html>secret</html>",
		"proxies: [{type: ss, server: demo.example.org, port: 443, cipher: aes-256-gcm, password: secret, plugin: custom}]",
		"proxies: [{type: ss, server: demo.example.org, port: 443, cipher: aes-256-gcm, password: secret, password: other}]",
		"proxies: [{type: trojan, server: demo.example.org, port: 443, password: secret, skip-cert-verify: true}]",
		"proxies: [{type: trojan, server: demo.example.org, port: 443, password: secret, tls: false}]",
		"proxies: [{type: trojan, server: demo.example.org, port: 443, password: secret}]\n---\nproxies: []",
		"proxies: &a [*a]",
		`{"outbounds":[{"type":"trojan","server":"demo.example.org","server_port":443,"password":"secret","tls":{"enabled":true,"insecure":true}}]}`,
		`{"outbounds":[{"type":"trojan","server":"demo.example.org","server_port":443,"password":"secret","tls":{"enabled":false}}]}`,
	} {
		items, _, err := ParseSource([]byte(raw))
		if err == nil || len(items) != 0 || strings.Contains(err.Error(), "secret") {
			t.Fatal("unsupported fields, credentials or aliases")
		}
	}
}

func TestSourceStructured(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	entries := []Entry{}
	for _, spec := range []xray.InboundSpec{
		{Protocol: "vless", UUID: "v-user", Port: 15000, Transport: "tcp", Security: "reality", ServerName: "dest.example.org", PublicKey: key, ShortID: "00aa", Flow: "xtls-rprx-vision"},
		{Protocol: "trojan", Password: "abc#123@:? +", Port: 15001, Transport: "ws", Host: "ws.example.org", Path: "/path?a=0", Security: "tls", SNI: "sni.example.org"},
		{Protocol: "vmess", UUID: "vm-user", Port: 15002, Transport: "ws", Security: "tls", SNI: "tls.example.org", Host: "ws.example.org", Path: "/web"},
		{Protocol: "shadowsocks", Password: "pw@abc", Method: "aes-128-gcm", Port: 15003},
		{Protocol: "hysteria2", Password: "hy#pass", Target: "salamander", PublicKey: "obfs-pass", Port: 15004, SNI: "tls.example.org"},
	} {
		entries = append(entries, Entry{Spec: spec, Label: "节点 " + spec.Protocol, Addr: "node.example.org"})
	}
	for format, doc := range map[string][]byte{"clash": Clash(entries, "test"), "sing-box": SingBox(entries, "test")} {
		nodes, skipped, err := ParseSource(doc)
		if err != nil || len(nodes) != len(entries) || skipped != 0 {
			t.Fatalf("%s: %v imported=%d skipped=%d", format, err, len(nodes), skipped)
		}
		for i, n := range nodes {
			if n.Name != entries[i].Label || n.Port != entries[i].Spec.Port || n.Protocol != entries[i].Spec.Protocol {
				t.Errorf("bad metadata %s", format)
			}
		}
		v, _ := url.Parse(nodes[0].URI)
		q := v.Query()
		if q.Get("security") != "reality" || q.Get("pbk") != key || q.Get("sni") != "dest.example.org" || q.Get("flow") != "xtls-rprx-vision" || q.Get("sid") != "00aa" || q.Get("fp") != "chrome" {
			t.Fatal("lost REALITY attributes")
		}
		trojan, _ := url.Parse(nodes[1].URI)
		if trojan.User.Username() != entries[1].Spec.Password || trojan.Query().Get("host") != "ws.example.org" || trojan.Query().Get("path") != "/path?a=0" || trojan.Query().Get("sni") != "sni.example.org" {
			t.Fatal("lost WebSocket or credential attributes")
		}
		if nodes[2].Security != "tls" || nodes[2].Transport != "ws" {
			t.Fatal("lost VMess options")
		}
		hy, _ := url.Parse(nodes[4].URI)
		if hy.User.Username() != "hy#pass" || hy.Query().Get("obfs-password") != "obfs-pass" {
			t.Fatal("lost obfuscation")
		}
	}
	entries[0].Spec.Transport = "xhttp"
	entries[0].Spec.Flow = "" // Vision requires the raw TCP transport.
	entries[0].Spec.Host = "host.example.org"
	entries[0].Spec.Path = "/hello"
	entries[0].Spec.Mode = "auto"
	mixed := append(Clash(entries[:1], "test"), []byte("\n")...)
	nodes, _, err := ParseSource(mixed)
	if err != nil || len(nodes) != 1 || nodes[0].Transport != "xhttp" || !strings.Contains(nodes[0].URI, "mode=auto") {
		t.Fatal("XHTTP conversion failed")
	}
}
