package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func subResponse(t *testing.T, body []byte) store.Subscription {
	t.Helper()
	var v struct{ Data store.Subscription }
	if err := json.Unmarshal(body, &v); err != nil || v.Data.ID == 0 || v.Data.Token == "" {
		t.Fatal("missing subscription")
	}
	return v.Data
}

func TestPersonalPublication(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	create := func(name, host string, port int) *store.Inbound {
		t.Helper()
		srv, err := st.CreateServer(name, host)
		if err != nil {
			t.Fatal(err)
		}
		x, err := st.CreateInbound(&store.Inbound{ServerID: srv.ID, Name: name, Port: port, Enabled: true, Protocol: "vless", Transport: "tcp", Security: "none", Params: `{"uuid":"original"}`})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	record := func(in *store.Inbound, ok bool) {
		t.Helper()
		srv, err := st.GetServer(in.ServerID)
		if err != nil {
			t.Fatal(err)
		}
		d := store.Deployment{Version: fmt.Sprint(in.Port), Address: srv.Address, Inbounds: []store.Inbound{*in}, AppliedAt: time.Now().Unix()}
		err = st.RecordDeployment(in.ServerID, store.DeploymentReceipt{Version: d.Version, At: d.AppliedAt, OK: ok}, &d)
		if err != nil {
			t.Fatal(err)
		}
	}
	a := create("Tokyo", "tokyo.example.test", 3001)
	s := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "Daily", "deployed_only": true}, 200).Body.Bytes())
	private := fmt.Sprintf("/api/subscriptions/%d", s.ID)
	fixed := "/sub/" + s.Token
	check := func(want string) {
		t.Helper()
		rec := c.request("GET", fixed+"?format=singbox", nil, 200)
		var v struct {
			Outbounds []struct {
				Tag, Server, UUID string
				Port              int `json:"server_port"`
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, x := range v.Outbounds {
			if x.Tag != "direct" {
				got = append(got, fmt.Sprintf("%s %s:%d %s", x.Tag, x.Server, x.Port, x.UUID))
			}
		}
		if strings.Join(got, ",") != want {
			t.Fatalf("unexpected published nodes %q, want %q", got, want)
		}
	}
	check("")
	record(a, true)
	const first = "Tokyo tokyo.example.test:3001 original"
	check(first)
	b := create("Hong Kong", "hk.example.test", 3002)
	check(first)
	record(b, false)
	check(first)
	record(b, true)
	const second = "Hong Kong hk.example.test:3002 original"
	check(first + "," + second)
	a.Params = `{"uuid":"new-secret"}`
	a.Port = 3010
	if err := st.UpdateInbound(a); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateServer(a.ServerID, "Tokyo", "replacement.example.test"); err != nil {
		t.Fatal(err)
	}
	record(a, false)
	check(first + "," + second)
	summary := c.request("GET", private+"/preview?nodes_only=1", nil, 200).Body.String()
	if strings.Contains(summary, "secret") || strings.Contains(summary, "original") || strings.Contains(summary, "content") || !strings.Contains(summary, "沿用") {
		t.Fatal("wrong summary, leaked credentials or missing warning")
	}
	record(a, true)
	check("Tokyo replacement.example.test:3010 new-secret," + second)
	for _, f := range []string{"clash", "v2ray", "singbox", "surge", "loon", "qx"} {
		public := c.request("GET", fixed+"?format="+f, nil, 200)
		preview := c.request("GET", private+"/preview?format="+f, nil, 200)
		var v struct {
			Content string
			Nodes   []publicationNode
		}
		if err := json.Unmarshal(preview.Body.Bytes(), &v); err != nil || v.Content == "" || v.Content != public.Body.String() || len(v.Nodes) != 2 || !v.Nodes[0].Included {
			t.Errorf("preview inconsistent for %s", f)
		}
		for _, h := range []string{preview.Header().Get("Cache-Control"), public.Header().Get("Cache-Control")} {
			if !strings.Contains(h, "no-store") {
				t.Fatal("cacheable subscription")
			}
		}
	}
	a.Enabled = false
	if err := st.UpdateInbound(a); err != nil {
		t.Fatal(err)
	}
	check(second)
	updated := subResponse(t, c.request("PUT", private, map[string]any{"name": "Only Tokyo", "inbound_ids": []int64{a.ID}}, 200).Body.Bytes())
	if updated.Token != s.Token || !updated.DeployedOnly {
		t.Fatal("partial update replaced publication policy or token")
	}
	check("")
	if err := st.DeleteInbound(a.ID); err != nil {
		t.Fatal(err)
	}
	check("")
	if !strings.Contains(c.request("GET", private+"/preview", nil, 200).Body.String(), "已删除") {
		t.Fatal("deleted selection not visible")
	}
	c.request("PUT", private, map[string]any{"inbound_ids": []int64{}}, 200)
	check(second)
	rotated := subResponse(t, c.request("POST", private+"/rotate", nil, 200).Body.Bytes())
	c.request("GET", fixed, nil, 404)
	fixed = "/sub/" + rotated.Token
	check(second)
}

func TestSubscriptionAccessAndTemplate(t *testing.T) {
	c := newTestClient(t)
	const base = "/api/subscriptions"
	const path = base + "/1"
	for _, endpoint := range []string{path + "/qr", path + "/preview"} {
		c.request("GET", endpoint, nil, 401)
	}
	c.request("POST", path+"/rotate", nil, 401)
	c.request("PUT", base+"/base-url", nil, 401)
	c.login()
	for _, raw := range []string{"javascript:alert(1)", "ftp://bad", "https://a@b", "https://", "//host", "http://example:70000", "https://a/?b=1", "https://a#f", "https://a/../bad", "http://a\\b", "http://a a"} {
		c.request("PUT", base+"/base-url", map[string]string{"base_url": raw}, 400)
	}
	for _, raw := range []string{"http://[::1]:8800/", "https://test.example:8443/project/", ""} {
		c.request("PUT", base+"/base-url", map[string]string{"base_url": raw}, 200)
		if got := c.app.st.GetSetting(subBaseKey); got != strings.TrimRight(raw, "/") {
			t.Fatal("unexpected base", got)
		}
	}
	c.request("POST", base, map[string]any{"name": "test", "template_id": 99}, 400)
	tpl := &store.Template{Name: "personal", Content: "# {{name}}\nproxies:\n{{proxies}}"}
	if err := c.app.st.SaveTemplate(tpl); err != nil {
		t.Fatal(err)
	}
	s := subResponse(t, c.request("POST", base, map[string]any{"name": "test", "template_id": tpl.ID}, 200).Body.Bytes())
	url := "/sub/" + s.Token + "?format=clash"
	if !strings.HasPrefix(c.request("GET", url, nil, 200).Body.String(), "# test") {
		t.Fatal("not using selected template")
	}
	c.request("DELETE", fmt.Sprintf("/api/templates/%d", tpl.ID), nil, 200)
	if strings.HasPrefix(c.request("GET", url, nil, 200).Body.String(), "# test") {
		t.Fatal("stale template")
	}
	c.request("GET", path+"/preview?format=unknown", nil, 400)
	c.request("GET", path+"/qr?format=unknown", nil, 400)
	qr := c.request("GET", path+"/qr?format=qx", nil, 200)
	if _, err := png.Decode(bytes.NewReader(qr.Body.Bytes())); err != nil || qr.Header().Get("Content-Type") != "image/png" || !strings.Contains(qr.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("missing private QR")
	}
	c.request("PUT", path, map[string]any{"expire_at": 1}, 200)
	c.request("GET", url, nil, 403)
}
