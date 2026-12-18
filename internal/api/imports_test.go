package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mmpanel/internal/store"
)

func TestImportedLinksArePrivateUntilSelected(t *testing.T) {
	c := newTestClient(t)
	const endpoint = "/api/imports"
	c.request("GET", endpoint, nil, 401)
	c.request("POST", endpoint+"/preview", nil, 401)
	c.request("POST", endpoint+"/1/link", nil, 401)
	c.login()
	dynamic := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "dynamic"}, 200).Body.Bytes())
	uri := `vless\://76ef279a-18aa-477f-9fc7-a9be45dd7231@node.example:24321?encryption=none&security=reality&sni=www\.example.com&fp=chrome&pbk=` +
		base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("q", 32))) +
		`&sid=ab183283&type=xhttp&host=www\.example.com&path=%2Fdemo&mode=auto#Example`
	normal := strings.ReplaceAll(uri, `\`, "")
	req := map[string]any{"link": uri}
	for _, p := range []string{endpoint + "/preview", endpoint} {
		r := c.request("POST", p, req, 200)
		if r.Header().Get("Cache-Control") != "no-store" || strings.Contains(r.Body.String(), "76ef279a") || strings.Contains(r.Body.String(), "pbk") || !strings.Contains(r.Body.String(), "xhttp") {
			t.Fatal("missing metadata or link leaked")
		}
	}
	rows, err := c.app.st.ListImports()
	if err != nil || len(rows) != 1 {
		t.Fatal("preview changed stored links")
	}
	first := fmt.Sprintf("%s/%d", endpoint, rows[0].ID)
	c.request("POST", endpoint, map[string]any{"link": normal + "-renamed"}, 409)
	c.request("POST", endpoint, map[string]any{"link": "https://example.org/sub/foo"}, 400)
	c.request("PUT", first, map[string]any{"name": "x\ny"}, 400)
	c.request("POST", endpoint, map[string]any{"link": "trojan://secret@edge.example:443"}, 200)
	summary := c.request("GET", endpoint, nil, 200).Body.String()
	if strings.Contains(summary, "76ef279a") || strings.Contains(summary, "secret") || !strings.Contains(summary, `"protocol":"vless"`) {
		t.Fatal("bad list metadata")
	}
	var out struct{ Link string }
	if err := json.Unmarshal(c.request("POST", first+"/link", nil, 200).Body.Bytes(), &out); err != nil || out.Link != normal {
		t.Fatal("copy failed")
	}
	if list, err := c.app.st.ListInbounds(0); err != nil || len(list) != 0 {
		t.Fatal("created managed node from client URI")
	}

	feed := func(s store.Subscription) string {
		t.Helper()
		result, err := base64.StdEncoding.DecodeString(c.request("GET", "/sub/"+s.Token+"?format=v2ray", nil, 200).Body.String())
		if err != nil {
			t.Fatal("invalid subscription")
		}
		return string(result)
	}
	if feed(dynamic) != "" {
		t.Fatal("old subscription exposed link")
	}
	c.request("POST", "/api/subscriptions", map[string]any{"name": "bad", "imports_only": true}, 400)
	c.request("POST", "/api/subscriptions", map[string]any{"name": "bad", "import_ids": []int{9999}}, 400)
	c.request("POST", "/api/subscriptions", map[string]any{"name": "bad", "import_ids": []int{1, 1}}, 400)
	only := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "selected", "imports_only": true, "import_ids": []int64{rows[0].ID}, "deployed_only": true}, 200).Body.Bytes())
	if feed(only) != normal {
		t.Fatal("lost XHTTP parameters or published unrelated links")
	}
	clash := c.request("GET", "/sub/"+only.Token+"?format=clash", nil, 200).Body.String()
	if !strings.Contains(clash, "xhttp-opts:") || !strings.Contains(clash, "reality-opts:") || !strings.Contains(clash, "/demo") {
		t.Fatal("Mihomo conversion lost XHTTP or REALITY")
	}
	c.request("GET", "/sub/"+only.Token+"?format=singbox", nil, 422)
	priv := fmt.Sprintf("/api/subscriptions/%d", only.ID)
	summary = c.request("GET", priv+"/preview?nodes_only=1&format=v2ray", nil, 200).Body.String()
	if strings.Contains(summary, "76ef279a") || !strings.Contains(summary, `"imported":true`) {
		t.Fatal("invalid preview")
	}
	only = subResponse(t, c.request("POST", priv+"/rotate", nil, 200).Body.Bytes())
	if feed(only) != normal {
		t.Fatal("rotation changed selected nodes")
	}
	edge, err := c.app.st.CreateServer("managed", "edge.example")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.app.st.CreateInbound(&store.Inbound{ServerID: edge.ID, Name: "Managed", Port: 443, Enabled: true, Protocol: "vless", Transport: "tcp", Security: "none", Params: `{"uuid":"managed"}`})
	if err != nil {
		t.Fatal(err)
	}
	only = subResponse(t, c.request("PUT", priv, map[string]any{"deployed_only": false}, 200).Body.Bytes())
	if feed(only) != normal || !strings.Contains(feed(dynamic), "managed") {
		t.Fatal("external-only scope exposed managed credentials")
	}
	mixed := subResponse(t, c.request("PUT", priv, map[string]any{"imports_only": false}, 200).Body.Bytes())
	if !strings.Contains(feed(mixed), "managed") || !strings.Contains(feed(mixed), normal) {
		t.Fatal("missing mixed entries")
	}
	c.request("PUT", first, map[string]any{"name": "Managed"}, 200)
	if !strings.HasSuffix(feed(mixed), "#Managed%20%282%29") {
		t.Fatal("duplicate node names in feed")
	}
	c.request("PUT", first, map[string]any{"enabled": false}, 200)
	if strings.Contains(feed(mixed), "76ef279a") {
		t.Fatal("disabled link still published")
	}
	c.request("PUT", first, map[string]any{"enabled": true, "name": "alias", "link": "trojan://demo@new.example:443#base"}, 200)
	if !strings.Contains(feed(mixed), "trojan://demo@new.example:443#alias") {
		t.Fatal("link replacement failed")
	}
	c.request("DELETE", first, nil, 200)
	c.request("POST", first+"/link", nil, 404)
	if strings.Contains(feed(mixed), "trojan") {
		t.Fatal("deleted link still published")
	}
}

func TestImportedLinksRejectCorruptSnapshot(t *testing.T) {
	c := newTestClient(t)
	c.login()
	name := strings.Repeat("东", 128)
	ids := []int64{}
	for _, addr := range []string{"one", "two", "three"} {
		var resp struct{ Data importSummary }
		raw := c.request("POST", "/api/imports", map[string]any{"name": name, "link": "trojan://test@" + addr + ".example:443"}, 200)
		if err := json.Unmarshal(raw.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, resp.Data.ID)
	}
	only := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "test", "imports_only": true, "import_ids": ids}, 200).Body.Bytes())
	if _, err := c.app.st.DB().Exec("UPDATE imported_nodes SET link=? WHERE id=?", "trojan://p@node.example:443\r\ntrojan://p@node.example:444", ids[2]); err != nil {
		t.Fatal(err)
	}
	pub, err := c.app.publishSub(&only, "v2ray")
	if err != nil || len(pub.Entries) != 2 || len(pub.Nodes) != 3 || pub.Nodes[2].Included {
		t.Fatal("invalid import published")
	}
	if pub.Nodes[1].Name != strings.Repeat("东", 124)+" (2)" {
		t.Fatal("duplicate name did not fit")
	}
}
