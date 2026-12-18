package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

func TestSubscriptionClientDetection(t *testing.T) {
	for _, tc := range []struct{ ua, query, want string }{
		{"Clash.Meta/1.0", "", "clash"}, {"Mihomo/1.19", "", "clash"}, {"Stash/2", "", "clash"},
		{"sing-box/1.14", "", "singbox"}, {"singbox", "auto", "singbox"},
		{"SFA/1", "", "singbox"}, {"SFI/1", "", "singbox"}, {"Mozilla/5 (SFM)", "", "singbox"},
		{"v2rayNG/1.9 (sing-box)", "", "v2ray"}, {"v2rayN/7.0", "", "v2ray"},
		{"MetaMask", "", "v2ray"}, {"", "", "v2ray"}, {"Surge/5", "", "surge"},
		{"Clash", "sing-box", "sing-box"}, {"SFA", "V2RAY", "v2ray"}, {"Unknown", "yaml", "yaml"},
	} {
		r := httptest.NewRequest("GET", "/sub/example?format="+tc.query, nil)
		r.Header.Set("User-Agent", tc.ua)
		if got := sniffFormat(r); got != tc.want {
			t.Errorf("ua=%q format=%q got %q, want %q", tc.ua, tc.query, got, tc.want)
		}
	}
}

func TestMergedSubscriptionOneURL(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	server, err := st.CreateServer("Home", "home.example.org")
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.CreateInbound(&store.Inbound{ServerID: server.ID, Name: "One", Port: 443, Enabled: true, Protocol: "trojan", Transport: "tcp", Security: "tls", Params: `{"password":"live-pass"}`})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := store.Deployment{Version: "v1", Address: server.Address, Inbounds: []store.Inbound{*in}, AppliedAt: 1234}
	if err := st.RecordDeployment(server.ID, store.DeploymentReceipt{Version: "v1", At: 1234, OK: true}, &snapshot); err != nil {
		t.Fatal(err)
	}
	in.Params = `{"password":"draft-pass"}`
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}

	body := sampleLine + "\nhy2://hy-pass@two.example.org:443?sni=two.example.org#DIRECT"
	c.app.sources.fetch = func(context.Context, string) ([]sub.Imported, int, error) {
		return sub.ParseSource([]byte(body))
	}
	payload := map[string]any{"name": "Provider", "url": sampleSource, "interval_hours": 6}
	var preview struct{ Data sourcePreview }
	if err := json.Unmarshal(c.request("POST", "/api/sources/preview", payload, 200).Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	payload["checksum"] = preview.Data.Checksum
	var added struct{ Data sourceSummary }
	if err := json.Unmarshal(c.request("POST", "/api/sources", payload, 200).Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	links, err := st.SourceImports(added.Data.ID)
	if err != nil || len(links) != 2 {
		t.Fatal("missing source group")
	}

	const xhttp = "vless://12345678-1234-4123-8123-000000000001@extra.example.org:443?security=tls&type=xhttp&mode=auto&path=%2Fa#XHTTP"
	var imported struct{ Data importSummary }
	if err := json.Unmarshal(c.request("POST", "/api/imports", map[string]any{"link": xhttp}, 200).Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}
	s := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{
		"name": "Mixed", "source_ids": []int64{added.Data.ID}, "import_ids": []int64{imported.Data.ID, links[0].ID}, "deployed_only": true,
	}, 200).Body.Bytes())
	api := fmt.Sprintf("/api/subscriptions/%d", s.ID)
	var shared struct{ Link string }
	if err := json.Unmarshal(c.request("POST", api+"/link?format=auto&origin=https://feed.example.test", nil, 200).Body.Bytes(), &shared); err != nil || shared.Link != "https://feed.example.test/sub/"+s.Token {
		t.Fatal("auto link was pinned or malformed")
	}
	path := "/sub/" + s.Token
	get := func(ua, query, mime string) string {
		t.Helper()
		r := httptest.NewRequest("GET", path+query, nil)
		r.Header.Set("User-Agent", ua)
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		h := w.Header()
		if w.Code != 200 || !strings.HasPrefix(h.Get("Content-Type"), mime) || !strings.Contains(h.Get("Cache-Control"), "no-store") || !strings.Contains(strings.Join(h.Values("Vary"), ","), "User-Agent") {
			t.Fatalf("unexpected response for %s, status %d", ua, w.Code)
		}
		return w.Body.String()
	}
	clash := get("Mihomo/1.19", "", "text/yaml")
	sing := get("SFA/1.13", "", "application/json")
	plain := get("v2rayNG", "", "text/plain")
	if get("sing-box", "?format=clash", "text/yaml") != clash || get("Unknown", "?format=sing-box", "application/json") != sing {
		t.Fatal("explicit format not honored")
	}
	var yamlDoc struct{ Proxies []struct{ Name string } }
	var jsonDoc struct{ Outbounds []struct{ Tag string } }
	if err := yaml.Unmarshal([]byte(clash), &yamlDoc); err != nil || len(yamlDoc.Proxies) != 4 || yamlDoc.Proxies[1].Name != "XHTTP" || yamlDoc.Proxies[2].Name != "One (2)" || yamlDoc.Proxies[3].Name != "DIRECT (2)" {
		t.Fatal("invalid YAML, duplicate or missing proxies")
	}
	if err := json.Unmarshal([]byte(sing), &jsonDoc); err != nil || len(jsonDoc.Outbounds) != 5 || jsonDoc.Outbounds[1].Tag != "One (2)" || jsonDoc.Outbounds[3].Tag != "🚀 节点选择" || jsonDoc.Outbounds[4].Tag != "direct" || strings.Contains(sing, "extra.example.org") {
		t.Fatal("sing-box should skip only XHTTP")
	}
	decoded, err := base64.StdEncoding.DecodeString(plain)
	if err != nil || len(strings.Split(string(decoded), "\n")) != 4 || !strings.Contains(string(decoded), xhttp) || !strings.Contains(string(decoded), "One%20%282%29") {
		t.Fatal("missing original links or aliases")
	}
	for _, data := range []string{clash, sing, string(decoded)} {
		if strings.Contains(data, "draft-pass") || strings.Contains(data, "private-token") || !strings.Contains(data, "live-pass") || strings.Count(data, "private-client") != 1 || !strings.Contains(data, "hy-pass") {
			t.Fatal("wrong versions, repeated connection, or source URL leaked")
		}
	}
	raw := c.request("GET", api+"/preview?format=singbox&nodes_only=1", nil, 200).Body.String()
	var summary struct {
		Formats map[string]formatCount
		Nodes   []publicationNode
	}
	if err := json.Unmarshal([]byte(raw), &summary); err != nil || len(summary.Nodes) != 4 || !strings.Contains(summary.Nodes[1].Reason, "XHTTP") || summary.Formats["singbox"] != (formatCount{3, 1}) || summary.Formats["clash"] != (formatCount{4, 0}) || summary.Formats["v2ray"] != (formatCount{4, 0}) {
		t.Fatal("preview counts or reasons do not match public links")
	}
	for _, leak := range []string{"content", "live-pass", "draft-pass", "private-", "hy-pass", "12345678", s.Token} {
		if strings.Contains(raw, leak) {
			t.Fatal("credentials in summary")
		}
	}
	c.request("GET", path+"?format=invalid", nil, 400)
	body += "\ntrojan://rotated@fresh.example.org:443#New"
	c.request("POST", fmt.Sprintf("/api/sources/%d/refresh", added.Data.ID), nil, 200)
	if !strings.Contains(get("Clash", "", "text/yaml"), "fresh.example.org") || !strings.Contains(get("SFI", "", "application/json"), "fresh.example.org") {
		t.Fatal("followed group did not refresh on the same URL")
	}
	c.request("PUT", fmt.Sprintf("/api/sources/%d", added.Data.ID), map[string]any{"enabled": false}, 200)
	if strings.Contains(get("Clash", "", "text/yaml"), "private-client") || strings.Contains(get("singbox", "", "application/json"), "hy-pass") {
		t.Fatal("disabled group still visible")
	}
}
