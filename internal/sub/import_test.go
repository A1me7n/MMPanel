package sub

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestImportShareLinks(t *testing.T) {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	vmess := `{"add":"node.example","port":"443","net":"ws","tls":"tls","id":"private-id","ps":"Tokyo","extra":{"flag":true}}`
	for _, tc := range []struct {
		url, protocol, transport string
	}{
		{"vless://private-id@node.example:443?type=xhttp&security=reality&pbk=" + enc(strings.Repeat("a", 32)) + "&sni=s.example&fp=chrome&sid=01af&mode=auto&path=%2Fpath&extra=%7B%7D#Test", "vless", "xhttp"},
		{"trojan://p%3Ass%40word@[2001:db8::3]:443?type=ws&security=tls", "trojan", "ws"},
		{"hy2://pwd@node.example:443?obfs=salamander&obfs-password=secret", "hysteria2", "udp"},
		{"tuic://fake:pwd@node.example:443?sni=s.example", "tuic", "udp"},
		{"anytls://secret@node.example:443", "anytls", "tcp"},
		{"socks5://node.example:443", "socks", "tcp"},
		{"wireguard://priv%3D@node.example:443?address=10.0.0.2", "wireguard", "udp"},
		{"ss://" + enc("aes-128-gcm:secret") + "@node.example:443/?plugin=demo%3Btest", "shadowsocks", "tcp"},
		{"ss://" + enc("aes-256-gcm:secret@node.example:443"), "shadowsocks", "tcp"},
		{"vmess://" + enc(vmess), "vmess", "ws"},
		{"vmess://" + base64.StdEncoding.EncodeToString([]byte(strings.Replace(vmess, `"443"`, "443", 1))), "vmess", "ws"},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			parsed, err := ParseImport(tc.url)
			if err != nil || parsed.Protocol != tc.protocol || parsed.Transport != tc.transport || parsed.Port != 443 || parsed.Link(parsed.Name) != tc.url {
				t.Fatalf("did not preserve imported URI: %v", err)
			}
			data, _ := json.Marshal(parsed)
			if strings.Contains(string(data), "private-id") || strings.Contains(string(data), "secret") || strings.Contains(string(data), "://") {
				t.Fatal("credentials exposed in metadata")
			}
			renamed, err := ParseImport(parsed.Link("节点 #2"))
			if err != nil || renamed.Name != "节点 #2" || renamed.Fingerprint() != parsed.Fingerprint() {
				t.Fatal("renaming changed connection options")
			}
		})
	}
}

func TestImportUnsafeLinks(t *testing.T) {
	for _, raw := range []string{
		"", "https://example.org/sub/token", "javascript://secret@node.example:443", "file:///var/lib/hosts",
		"vmess://not-json", "ss://bad@node.example:443", "vless://node.example:443", "vless://secret@node.example",
		"trojan://secret@node.example:0", "trojan://secret@node.example:99999", "trojan://secret@node.example:123%00",
		"trojan://secret@node.example:443\nss://next@node.example:443", "trojan://secret@node.example:443#x%0ay",
		"trojan://secret@node.example:443#%0D", "vless://secret@node.example:443?security=reality&pbk=bad",
		"trojan://secret@node.example:443?host=demo%0D%0Aheader", "trojan://secret@node.example:443?q=%00",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"node.example","id":"x","port":"443","path":"/test\nnext"}`)),
		"tuic://secret@node.example:443", "trojan://secret@node.example:443#" + strings.Repeat("a", 8192),
	} {
		if _, err := ParseImport(raw); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("accepted invalid link or leaked credentials")
		}
	}
}

func TestImportV2RayRejectsNewline(t *testing.T) {
	for _, uri := range []string{"trojan://p@node.example:443\r\ntrojan://p@node.example:444", "trojan://p@node.example:443\u2028#name"} {
		if len(V2Ray([]Entry{{OriginalURI: uri}})) != 0 {
			t.Fatal("unexpected line break in subscription")
		}
	}
}
