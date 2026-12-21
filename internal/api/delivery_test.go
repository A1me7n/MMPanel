package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestDeviceSubscriptionLifeCycle(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	srv, err := st.CreateServer("self", "192.0.2.22")
	if err != nil {
		t.Fatal(err)
	}
	const master = "0574690e-965a-4c62-a809-8d335e23b4c9"
	item, err := st.CreateInbound(&store.Inbound{ServerID: srv.ID, Enabled: true, Port: 2345, Protocol: "vless", Name: "one", Transport: "tcp", Security: "none", Core: "xray", Params: `{"uuid":"` + master + `"}`})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := st.CreateSub("demo", []int64{item.ID})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/subscriptions/%d", sub.ID)
	change := func(action string, fields map[string]any) {
		t.Helper()
		fields["confirm"] = true
		fields["password"] = c.password
		fields["action"] = action
		securityWrite(c, "POST", path+"/activity", fields, 200)
	}
	plan := func() *deploymentPlan {
		t.Helper()
		p, err := c.app.serverConfig(srv.ID)
		if err != nil || p.blocked != "" {
			t.Fatal("plan", err)
		}
		return p
	}
	record := func(p *deploymentPlan) {
		t.Helper()
		p.snapshot.AppliedAt = time.Now().Unix()
		err := st.RecordDeployment(srv.ID, store.DeploymentReceipt{At: p.snapshot.AppliedAt, Version: p.snapshot.Version, OK: true}, &p.snapshot)
		if err != nil {
			t.Fatal(err)
		}
	}
	initial := plan()
	record(initial)
	securityWrite(c, "POST", path+"/activity", map[string]any{"action": "add", "name": "phone", "password": c.password}, 400)
	change("add", map[string]any{"name": "phone"})
	devices, err := st.SubDevices(sub.ID)
	if err != nil || len(devices) != 1 {
		t.Fatal("device missing", err)
	}
	did := devices[0].ID
	token, err := st.SubDeviceToken(sub.ID, did)
	if err != nil || token == sub.Token || len(token) < 48 {
		t.Fatal("bad token", err)
	}
	dev, err := st.DeviceByToken(token)
	if err != nil || dev == nil || dev.UUID == master || dev.UUID == "" {
		t.Fatal("bad isolated credential")
	}
	activity := func(n, ready, pending, remove int) {
		t.Helper()
		res := c.request("GET", path+"/activity", nil, 200)
		for _, v := range []string{master, sub.Token, token, dev.UUID, dev.Password, "192.0.2.1\"", c.password, "private-test"} {
			if strings.Contains(res.Body.String(), v) {
				t.Fatal("sensitive activity data")
			}
		}
		var a struct {
			Servers []deviceServer
			Rows    []store.Delivery
		}
		if err := json.Unmarshal(res.Body.Bytes(), &a); err != nil || len(a.Rows) != n {
			t.Fatalf("wrong activity count %d (want %d)", len(a.Rows), n)
		}
		if ready+pending+remove > 0 {
			if len(a.Servers) != 1 || a.Servers[0].Ready != ready || a.Servers[0].Pending != pending || a.Servers[0].Remove != remove {
				t.Fatal("device deployment summary", a.Servers)
			}
		} else if len(a.Servers) != 0 {
			t.Fatal("obsolete device state")
		}
	}
	feed := "/sub/" + token
	c.request("GET", feed, nil, 422)
	c.request("GET", path+"/preview", nil, 200)
	c.request("DELETE", path, nil, 409)
	activity(0, 0, 1, 0)
	p := plan()
	raw, _ := json.Marshal(p.config)
	snapshot, _ := json.Marshal(p.snapshot)
	if p.snapshot.SourceHash == initial.snapshot.SourceHash || p.snapshot.Version == initial.snapshot.Version || !strings.Contains(string(raw), dev.UUID) || !strings.Contains(string(raw), master) || strings.Contains(string(snapshot), dev.UUID) {
		t.Fatal("incorrect device isolation in deployment")
	}
	record(p)
	activity(0, 1, 0, 0)
	c.request("HEAD", feed+"?format=v2ray", nil, 200)
	activity(0, 1, 0, 0)
	r := httptest.NewRequest("GET", feed, nil)
	r.Header.Set("User-Agent", "v2rayNG private-test")
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	b, err := base64.StdEncoding.DecodeString(w.Body.String())
	if w.Code != 200 || err != nil || !strings.Contains(string(b), dev.UUID) || strings.Contains(string(b), master) {
		t.Fatalf("invalid device feed, status %d", w.Code)
	}
	activity(1, 1, 0, 0)
	rmain := c.request("GET", "/sub/"+sub.Token+"?format=clash", nil, 200)
	if !strings.Contains(rmain.Body.String(), master) || strings.Contains(rmain.Body.String(), dev.UUID) {
		t.Fatal("main feed used device credential")
	}
	activity(2, 1, 0, 0)
	change("settings", map[string]any{"paused": true, "alerts": true, "strategy": "auto"})
	c.request("GET", feed, nil, 403)
	c.request("GET", "/sub/"+sub.Token, nil, 403)
	activity(2, 1, 0, 0)
	change("settings", map[string]any{"paused": false, "alerts": true, "strategy": "auto"})
	c.request("POST", path+"/rotate", nil, 200)
	c.request("GET", "/sub/"+sub.Token, nil, 404)
	c.request("GET", feed+"?format=singbox", nil, 200)
	change("revoke", map[string]any{"device": did})
	c.request("GET", feed, nil, 404)
	activity(3, 0, 0, 1)
	c.request("DELETE", path, nil, 409)
	p = plan()
	if p.snapshot.Version != initial.snapshot.Version {
		t.Fatal("revoked device remained in plan")
	}
	record(p)
	activity(3, 0, 0, 0)
	c.request("DELETE", path, nil, 200)
}

func TestDeviceStrategyAndBatchDraft(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	s, err := st.CreateServer("vps", "node.example.org")
	if err != nil {
		t.Fatal(err)
	}
	add := func(name string, port int) *store.Inbound {
		x, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Enabled: true, Port: port, Protocol: "trojan", Core: "xray", Name: name, Transport: "tcp", Params: `{"password":"test"}`})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	a, b := add("alpha", 1234), add("beta", 1235)
	sub, err := st.CreateSub("test", []int64{a.ID, b.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		id   int64
		role string
	}{{a.ID, "backup"}, {b.ID, "main"}} {
		securityWrite(c, "POST", "/api/lines", map[string]any{"action": "role", "key": lineKey(false, x.id), "role": x.role}, 200)
	}
	for _, strategy := range []string{"", "auto", "fallback"} {
		if err := st.UpdateSubAccess(sub.ID, false, false, strategy, store.SecurityEvent{}); err != nil {
			t.Fatal(err)
		}
		clash := c.request("GET", "/sub/"+sub.Token+"?format=clash", nil, 200).Body.String()
		box := c.request("GET", "/sub/"+sub.Token+"?format=singbox", nil, 200).Body.String()
		if strings.Contains(clash, "type: fallback") != (strategy == "fallback") || strings.Contains(box, `"type": "urltest"`) != (strategy != "") || !json.Valid([]byte(box)) {
			t.Fatalf("wrong route group mode %s", strategy)
		}
		for _, doc := range []string{clash, box} {
			if !strings.Contains(doc, "alpha") || !strings.Contains(doc, "beta") || (strings.Index(doc, "beta") < strings.Index(doc, "alpha")) != (strategy != "") {
				t.Fatalf("wrong order in %s", strategy)
			}
		}
	}
	securityWrite(c, "POST", fmt.Sprintf("/api/subscriptions/%d/activity", sub.ID), map[string]any{"action": "add", "password": c.password, "confirm": true, "name": "laptop"}, 200)
	p, err := c.app.serverConfig(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	c.request("POST", fmt.Sprintf("/api/servers/%d/batch-inbounds", s.ID), map[string]any{"version": p.snapshot.Version, "items": []batchItem{{Profile: "vision", Name: "more", Port: 24561}}}, 200)
}
