package sub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"mmpanel/internal/xray"
)

const exportUUID = "12345678-aaaa-4111-8abc-0123456789ab"

func external(t *testing.T, raw, label string) Entry {
	t.Helper()
	in, err := ParseImport(raw)
	if err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	return in.Entry(label)
}

func TestEightStructuredFormats(t *testing.T) {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	vmess := `{"v":"2","add":"node.example","port":"443","id":"` + exportUUID + `","aid":4,"net":"ws","tls":"tls","scy":"aes-128-gcm","sni":"tls.example","host":"ws.example","path":"/web","type":"none","ps":"demo"}`
	routes := []string{
		"vless://" + exportUUID + "@node.example:443?security=reality&flow=xtls-rprx-vision&encryption=none&type=tcp&fp=firefox&pbk=" + b64(strings.Repeat("a", 32)) + "&sni=tls.example&sid=df12",
		"vmess://" + b64(vmess),
		"trojan://p%23ss%3A%20x%40@node.example:8443?type=ws&path=%2Fweb%3Fx%3D1&host=ws.example&security=tls&sni=tls.example&alpn=h2%2Chttp%2F1.1",
		"ss://" + b64("aes-256-gcm:secret+?@:@node.example:8823"),
		"hy2://password@node.example:1194?sni=h3.example&obfs=salamander&obfs-password=another",
		"tuic://" + exportUUID + ":pw@node.example:23456?alpn=h3&congestion_control=bbr&udp_relay_mode=native&sni=h3.example",
		"anytls://pw@node.example:10000?sni=tls.example&fp=chrome",
		"socks://" + b64("alice:pw+\u003d") + "@[2001:db8::8]:1080",
	}
	nodes := make([]Entry, len(routes))
	for i, route := range routes {
		in, err := ParseImport(route)
		if err != nil {
			t.Fatalf("fixture %d parsing failed", i)
		}
		n := in.Entry("节点 #" + in.Protocol)
		nodes[i] = n
		data, _ := json.Marshal(n)
		if bytes.Contains(data, []byte("secret")) || bytes.Contains(data, []byte(exportUUID)) || bytes.Contains(data, []byte("://")) {
			t.Fatal("metadata leaks credentials")
		}
		for _, format := range []string{"clash", "mihomo", "clash-meta", "yaml", "sing-box", "singbox", "v2ray"} {
			if why := UnsupportedReason(n, format); why != "" || !Supports(n, format) {
				t.Fatalf("entry %d rejected in %s: %s", i, format, why)
			}
		}
	}
	for _, format := range []string{"mihomo", "singbox"} {
		raw, _ := Render(nodes, "test", format)
		sing := format == "singbox"
		var block []map[string]any
		if sing {
			var config struct {
				Outbounds []map[string]any
				Route     struct{ Final string }
			}
			if json.Unmarshal(raw, &config) != nil || len(config.Outbounds) != len(nodes)+2 || config.Route.Final != "🚀 节点选择" {
				t.Fatal("invalid sing-box config")
			}
			block = config.Outbounds
			group := block[len(nodes)]
			choices, ok := group["outbounds"].([]any)
			if !ok || len(choices) != len(nodes) || group["type"] != "selector" || group["tag"] != config.Route.Final || group["default"] != nodes[0].Label {
				t.Fatal("missing sing-box node selector")
			}
			for i, n := range nodes {
				if choices[i] != n.Label {
					t.Fatal("wrong selector member")
				}
			}
		} else {
			var config struct{ Proxies []map[string]any }
			if yaml.Unmarshal(raw, &config) != nil || len(config.Proxies) != len(nodes) {
				t.Fatal("invalid Mihomo config")
			}
			block = config.Proxies
		}
		v := block[0]
		key := func(c, s string) string {
			if sing {
				return s
			}
			return c
		}
		tls := v
		if sing {
			tls = v["tls"].(map[string]any)
		}
		reality := tls[key("reality-opts", "reality")].(map[string]any)
		if tls[key("servername", "server_name")] != "tls.example" || reality[key("public-key", "public_key")] != b64(strings.Repeat("a", 32)) || reality[key("short-id", "short_id")] != "df12" || v["flow"] != "xtls-rprx-vision" {
			t.Fatalf("lost REALITY options in %s", format)
		}
		if block[1][key("cipher", "security")] != "aes-128-gcm" || block[1]["uuid"] != exportUUID {
			t.Fatal("lost VMess options")
		}
		if block[2]["password"] != "p#ss: x@" || block[3]["password"] != "secret+?@:" {
			t.Fatal("altered password")
		}
		if block[5][key("udp-relay-mode", "udp_relay_mode")] != "native" || block[5][key("congestion-controller", "congestion_control")] != "bbr" {
			t.Fatal("bad TUIC options")
		}
		if block[7]["username"] != "alice" || block[7]["password"] != "pw+=" || block[7]["server"] != "2001:db8::8" {
			t.Fatal("lost SOCKS credentials / IPv6")
		}
		again, skipped, err := ParseSource(raw)
		if err != nil || len(again) != len(nodes) || skipped != 0 {
			t.Fatalf("%s roundtrip: %d included, %d skipped: %v", format, len(again), skipped, err)
		}
		for i, node := range again {
			if node.Protocol != nodes[i].Spec.Protocol || node.Name != nodes[i].Label {
				t.Fatalf("wrong %s roundtrip metadata %d", format, i)
			}
		}
	}
}

func TestMihomoXHTTPAndAliases(t *testing.T) {
	pbk := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	link := "vless://" + exportUUID + "@edge.example:24321?encryption=none&security=reality&fp=chrome&pbk=" + pbk + "&sid=01af&sni=www.example.org&type=xhttp&path=%2Fdemo&mode=auto&host=www.example.org#One"
	e := external(t, link, "One")
	e.Label = "Two"
	managed := Entry{Spec: xray.InboundSpec{Protocol: "vless", UUID: exportUUID, Port: 24321, Transport: "xhttp", Security: "reality", Mode: "auto", Path: "/demo", PublicKey: pbk, ShortID: "01af", SNI: "www.example.org", Host: "www.example.org"}, Label: "Other", Addr: "edge.example"}
	for _, n := range []Entry{e, managed} {
		if why := UnsupportedReason(n, "sing-box"); !strings.Contains(why, "XHTTP") || bytes.Contains(SingBox([]Entry{n}, "demo"), []byte(n.Label)) {
			t.Fatal("sing-box must skip XHTTP")
		}
		if !Supports(n, "mihomo") {
			t.Fatal("Mihomo should export VLESS XHTTP")
		}
		p := ClashDoc([]Entry{n}, "demo")["proxies"].([]any)[0].(map[string]any)
		x := p["xhttp-opts"].(map[string]any)
		if p["network"] != "xhttp" || p["name"] != n.Label || p["tls"] != true || x["path"] != "/demo" || x["mode"] != "auto" || x["host"] != "www.example.org" {
			t.Fatal("missing XHTTP options")
		}
	}
	got, _ := base64.StdEncoding.DecodeString(string(V2Ray([]Entry{e})))
	if string(got) != strings.Replace(link, "#One", "#Two", 1) {
		t.Fatal("changed V2Ray connection parameters")
	}
	managed.Spec.Protocol = "vmess"
	if Supports(managed, "mihomo") {
		t.Fatal("Mihomo only supports xhttp with VLESS")
	}
}

func TestStructuredConversionPreservesVerification(t *testing.T) {
	for _, flag := range []string{"true", "false", "1", "0"} {
		e := external(t, "trojan://pw@node.example:443?allowInsecure="+flag, "verify")
		yes := flag == "true" || flag == "1"
		for _, sing := range []bool{false, true} {
			p, why := structured(e, sing)
			if why != "" {
				t.Fatal(why)
			}
			if sing {
				p = p["tls"].(map[string]any)
			}
			if (p["insecure"] == true || p["skip-cert-verify"] == true) != yes {
				t.Fatal("certificate policy changed")
			}
		}
	}
	for _, link := range []string{
		"trojan://pw@node.example:443?security=none",
		"trojan://pw@node.example:443?security=tls&security=none",
		"trojan://pw@node.example:443?insecure=true&allowInsecure=false",
		"trojan://pw@node.example:443?pinSHA256=secret",
		"hy2://pw@node.example:443?mport=10-20",
		"tuic://" + exportUUID + ":pw@node.example:443?type=tcp",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@node.example:1234?plugin=custom",
		"vless://" + exportUUID + "@node.example:443?security=tls&type=ws&flow=xtls-rprx-vision",
		"vless://" + exportUUID + "@node.example:443?type=unknown",
		"vless://" + exportUUID + "@node.example:443?security=tls&encryption=" + url.QueryEscape("custom"),
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"node.example","port":"443","id":"`+exportUUID+`","extra":{"key":"secret"}}`)),
	} {
		e := external(t, link, "PrivateAlias")
		for _, format := range []string{"clash", "sing-box", "surge", "loon", "qx"} {
			msg := UnsupportedReason(e, format)
			out, _ := Render([]Entry{e}, "demo", format)
			if msg == "" || strings.Contains(msg, "secret") || bytes.Contains(out, []byte(e.Label)) {
				t.Fatalf("unsafe conversion in %s", format)
			}
		}
		if !Supports(e, "v2ray") {
			t.Fatal("raw URI should remain available")
		}
	}
}

func TestMixedProfileIsolatesCustomUserIDs(t *testing.T) {
	good := external(t, "trojan://test@other.example:443#Good", "Good")
	for _, raw := range []string{
		"vless://client-credential@node.example:443#Nonstandard",
		"tuic://xxxxxxxx-aaaa-4111-8abc-0123456789ab:pw@node.example:443#Nonstandard",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"node.example","port":"443","id":"short","ps":"Nonstandard"}`)),
	} {
		bad := external(t, raw, "Nonstandard")
		for _, f := range []string{"clash", "singbox"} {
			why := UnsupportedReason(bad, f)
			doc, _ := Render([]Entry{bad, good}, "test", f)
			if !strings.Contains(why, "UUID") || bytes.Contains(doc, []byte("Nonstandard")) || !bytes.Contains(doc, []byte("Good")) {
				t.Fatalf("invalid UUID contaminated %s profile", f)
			}
		}
		got, err := base64.StdEncoding.DecodeString(string(V2Ray([]Entry{bad})))
		if err != nil || string(got) != raw {
			t.Fatal("lost original custom user ID")
		}
	}
}

func TestEmptyMihomoUsesBuiltinDirect(t *testing.T) {
	for _, entries := range [][]Entry{nil, {external(t, "vless://custom@node.example:443", "Unavailable")}} {
		doc := ClashDoc(entries, "empty")
		if proxies := doc["proxies"].([]any); proxies == nil || len(proxies) != 0 {
			t.Fatal("empty output must not shadow built-in proxies")
		}
		names := doc["proxy-groups"].([]any)[1].(map[string]any)["proxies"].([]string)
		if len(names) != 1 || names[0] != "DIRECT" {
			t.Fatal("expected a valid empty fallback")
		}
	}
}
