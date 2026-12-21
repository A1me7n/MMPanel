package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

func TestSourceUserinfoPartialAndInvalid(t *testing.T) {
	u := sourceUserinfo([]string{"UPLOAD = 10 ; download= 95 ; unknown=private-token", " total=100; expire=1800000000"}, 123)
	if u.Remaining == nil || *u.Remaining != 0 || *u.Used != 105 || u.CollectedAt != 123 || u.Expire != 1800000000 {
		t.Fatalf("unexpected usage %+v", u)
	}
	for _, s := range []string{"", "token=private", "expire=-1", "total=99999999999999999999999", "expire=99999999999999", "upload=0; upload=1"} {
		if got := sourceUserinfo([]string{s}, 123); got.CollectedAt != 0 {
			t.Fatalf("accepted invalid usage %s", s)
		}
	}
	for _, s := range []string{"download=9;total=10", "upload=0;download=-1;total=10", "upload=9223372036854775807;download=1;total=4", "upload=0;download=9;total=0", "upload=0;download=1;download=2;total=2"} {
		if got := sourceUserinfo([]string{s}, 123); got.Remaining != nil || got.CollectedAt == 0 {
			t.Fatalf("computed remainder from incomplete usage %s", s)
		}
	}
}

func TestSourceAlertsManualAndDedup(t *testing.T) {
	c := newTestClient(t)
	c.login()
	var calls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v struct{ Text string }
		if json.NewDecoder(r.Body).Decode(&v) != nil || !strings.Contains(v.Text, "套餐") || !strings.Contains(v.Text, "流量") || strings.Contains(v.Text, "private-") {
			t.Error("unexpected notification")
		}
		calls.Add(1)
	}))
	defer target.Close()
	u := sourceUserinfo([]string{"expire=10050;upload=5;download=85;total=100"}, 10000)
	x := store.SubscriptionSource{Name: "Demo", Enabled: true, URL: sampleSource}
	x.Usage = &u
	x.Alerts = store.SourceAlerts{ExpireDays: 1, UsedPercent: 90}
	if err := c.app.st.SaveSource(&x, []store.SourceNode{{Name: "One", Link: sampleLine, Fingerprint: "first"}}); err != nil {
		t.Fatal(err)
	}
	c.app.refreshDueSources(10000)
	if err := c.app.st.SetSetting("webhook_url", target.URL); err != nil {
		t.Fatal(err)
	}
	c.app.refreshDueSources(10001)
	c.app.refreshDueSources(10002)
	if calls.Load() != 1 {
		t.Fatal("did not deliver exactly once after channel was configured")
	}
	update := func(usage *store.SourceUsage, enabled bool) {
		s, err := c.app.st.GetSource(x.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.Enabled, s.Usage = enabled, usage
		if err := c.app.st.SaveSource(s, nil); err != nil {
			t.Fatal(err)
		}
	}
	update(nil, true)
	c.app.refreshDueSources(10003)
	update(&u, true)
	c.app.refreshDueSources(10004)
	if calls.Load() != 1 {
		t.Fatal("missing data incorrectly reset dedup")
	}
	u = sourceUserinfo([]string{"expire=10050;upload=10;download=90;total=100"}, 10060)
	update(&u, false)
	c.app.refreshDueSources(10060)
	if calls.Load() != 1 {
		t.Fatal("disabled source alert")
	}
	update(&u, true)
	c.app.refreshDueSources(10061)
	c.app.refreshDueSources(10062)
	if calls.Load() != 2 {
		t.Fatal("expiry/exhaustion escalation was not deduplicated")
	}
	recovered := sourceUserinfo([]string{"expire=999999;upload=0;download=0;total=100"}, 10063)
	update(&recovered, true)
	c.app.refreshDueSources(10063)
	update(&u, true)
	c.app.refreshDueSources(10064)
	if calls.Load() != 3 {
		t.Fatal("recovery did not rearm reminders")
	}
}

func TestSourcePolicyAcrossFormats(t *testing.T) {
	c := newTestClient(t)
	c.request("POST", "/api/sources/1/rules-preview", map[string]any{}, 401)
	c.login()
	body := strings.Join([]string{
		"trojan://private-1@a.example.org:443#HK-PRO-Z",
		"trojan://private-2@b.example.org:443#香港-PRO-A",
		"trojan://private-3@c.example.org:443#香港-PRO-A",
		"trojan://private-4@d.example.org:443#HK-basic",
		"trojan://private-5@e.example.org:443#HK-PRO-Test",
		"trojan://private-6@f.example.org:443#SG-PRO",
		"vless://private-7@g.example.org:443#HK-PRO",
	}, "\n")
	c.app.sources.fetch = func(context.Context, string) ([]sub.Imported, int, error) { return sub.ParseSource([]byte(body)) }
	c.request("POST", "/api/sources", map[string]any{"url": sampleSource, "name": "Demo"}, 200)
	sources, _ := c.app.st.ListSources()
	x := sources[0]
	path := fmt.Sprintf("/api/sources/%d", x.ID)
	for _, bad := range []map[string]any{
		{"policy": map[string]any{"include": []string{"https://private"}}},
		{"policy": map[string]any{"regions": []string{"bad"}}},
		{"policy": map[string]any{"protocols": []string{"bad"}}},
		{"policy": map[string]any{"group": "random"}},
		{"alerts": map[string]any{"used_percent": 101}},
		{"alerts": map[string]any{"expire_days": -1}},
	} {
		c.request("PUT", path, bad, 400)
	}
	p := store.SourcePolicy{Include: []string{"pro"}, Exclude: []string{"test"}, Regions: []string{"香港"}, Protocols: []string{"TROJAN"}, Replace: "PRO", With: "fast", Prefix: "home-", Suffix: "-1", Group: "region", Sort: "name_desc", DedupeName: true}
	input := map[string]any{"policy": p}
	preview := c.request("POST", path+"/rules-preview", input, 200).Body.String()
	var info struct {
		Nodes   []publicationNode
		Formats map[string]formatCount
	}
	if strings.Contains(preview, "private-") || json.Unmarshal([]byte(preview), &info) != nil || len(info.Nodes) != 7 {
		t.Fatal("unsafe or incomplete preview")
	}
	for _, f := range []string{"clash", "singbox", "v2ray"} {
		if info.Formats[f] != (formatCount{2, 5}) {
			t.Fatalf("%s count mismatch %v", f, info.Formats)
		}
	}
	for _, reason := range []string{"重名", "保留关键词", "排除关键词", "地区", "协议"} {
		if !strings.Contains(preview, reason) {
			t.Fatalf("missing exclusion reason %s", reason)
		}
	}
	subscription := subResponse(t, c.request("POST", "/api/subscriptions", map[string]any{"name": "Demo", "imports_only": true, "source_ids": []int64{x.ID}}, 200).Body.Bytes())
	old, _ := c.app.st.SourceImports(x.ID)
	original, _ := c.app.publishSub(&subscription, "v2ray")
	if len(original.Entries) != 7 {
		t.Fatal("preview changed live policy")
	}
	input["revision"] = "stale"
	c.request("PUT", path, input, 409)
	input["revision"] = x.Revision
	c.request("PUT", path, input, 200)
	for _, f := range []string{"clash", "singbox", "v2ray"} {
		pub, err := c.app.publishSub(&subscription, f)
		if err != nil || len(pub.Entries) != 2 || pub.Entries[0].Label != "[香港] home-香港-fast-A-1" || pub.Entries[1].Label != "[香港] home-HK-fast-Z-1" {
			t.Fatalf("wrong %s publication: %v", f, pub.Nodes)
		}
		raw := c.request("GET", "/sub/"+subscription.Token+"?format="+f, nil, 200).Body.String()
		if f == "v2ray" {
			b, _ := base64.StdEncoding.DecodeString(raw)
			raw = string(b)
		}
		if !strings.Contains(raw, "private-1") || !strings.Contains(raw, "private-2") || !strings.Contains(raw, "fast-Z-1") || strings.Contains(raw, "private-3") || strings.Contains(raw, "private-4") || strings.Contains(raw, "private-token") {
			t.Fatalf("wrong rendered feed %s", f)
		}
	}
	single := store.Subscription{ImportsOnly: true, ImportIDs: fmt.Sprintf("[%d]", old[3].ID)}
	if pub, err := c.app.publishSub(&single, "v2ray"); err != nil || len(pub.Entries) != 0 {
		t.Fatal("single selection bypassed filter")
	}
	c.request("PUT", path, map[string]any{"policy": map[string]any{}}, 200)
	if pub, err := c.app.publishSub(&single, "v2ray"); err != nil || len(pub.Entries) != 1 || pub.Entries[0].Label != "HK-basic" {
		t.Fatal("clearing policy failed")
	}
	after, _ := c.app.st.SourceImports(x.ID)
	for i, n := range old {
		if n != after[i] {
			t.Fatal("policy mutated provider nodes")
		}
	}
}

func TestSourceHistoryRestoreAndRotation(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/sources/1/history", nil, 401)
	c.request("POST", "/api/sources/1/restore", nil, 401)
	c.login()
	body := sampleLine + "\ntrojan://private-second@two.example.org:443#Two\ntrojan://private-third@three.example.org:443#Three"
	c.app.sources.fetch = func(context.Context, string) ([]sub.Imported, int, error) { return sub.ParseSource([]byte(body)) }
	c.request("POST", "/api/sources", map[string]any{"url": sampleSource, "name": "History", "interval_hours": 6}, 200)
	sources, _ := c.app.st.ListSources()
	x := sources[0]
	path := fmt.Sprintf("/api/sources/%d", x.ID)
	old, _ := c.app.st.SourceImports(x.ID)
	c.request("PUT", fmt.Sprintf("/api/imports/%d", old[1].ID), map[string]bool{"enabled": false}, 200)
	body = "trojan://private-third@three.example.org:443#Three\ntrojan://private-rotated@one.example.org:443#One\ntrojan://private-new@four.example.org:443#Four"
	for range 2 {
		c.request("POST", path+"/refresh", nil, 200)
	}
	var h struct {
		Data     []sourceComparison
		Revision string
	}
	raw := c.request("GET", path+"/history", nil, 200).Body.String()
	if strings.Contains(raw, "private-") || json.Unmarshal([]byte(raw), &h) != nil || len(h.Data) != 1 || h.Data[0].Changes != (store.SourceChanges{Added: 1, Removed: 1, Updated: 1, Reordered: true}) || len(h.Data[0].Details) != 3 {
		t.Fatalf("wrong history: %v", h)
	}
	request := map[string]any{"revision": h.Revision, "version": h.Data[0].Revision, "confirm": false}
	c.request("POST", path+"/restore", request, 400)
	request["confirm"] = true
	c.request("PUT", fmt.Sprintf("/api/imports/%d", old[0].ID), map[string]bool{"enabled": false}, 200)
	c.request("PUT", path, map[string]any{"policy": store.SourcePolicy{Prefix: "New"}}, 200)
	before, _ := c.app.st.GetSource(x.ID)
	c.request("POST", path+"/restore", request, 200)
	c.request("POST", path+"/restore", request, 409)
	after, _ := c.app.st.GetSource(x.ID)
	rows, _ := c.app.st.SourceImports(x.ID)
	if len(rows) != len(old) || rows[0].Link != old[0].Link || rows[0].ID != old[0].ID || rows[0].Enabled || rows[1].Enabled || rows[1].ID == old[1].ID || rows[2].ID != old[2].ID {
		t.Fatal("unsafe restore of IDs or disabled selections")
	}
	if after.Policy.Prefix != "New" || before.NextRefresh != after.NextRefresh || after.RestoredFrom == 0 || len(after.History) != 2 {
		t.Fatal("restored stale policy, scheduler or history")
	}
	for i := range 4 {
		body = fmt.Sprintf("trojan://private-%d@one.example.org:443#One", i)
		c.request("POST", path+"/refresh", nil, 200)
	}
	after, _ = c.app.st.GetSource(x.ID)
	if len(after.History) != 3 {
		t.Fatal("history not capped")
	}
	if _, err := c.app.st.SourceArchive(x.ID, h.Data[0].Revision); err == nil {
		t.Fatal("retained evicted archive")
	}
	c.request("PUT", path, map[string]string{"url": sampleSource + "changed"}, 200)
	replaced, _ := c.app.st.GetSource(x.ID)
	if len(replaced.History) != 0 {
		t.Fatal("history crossed provider boundary")
	}
	for _, v := range after.History {
		if _, err := c.app.st.SourceArchive(x.ID, v.Revision); err == nil {
			t.Fatal("archive survived address replacement")
		}
	}
}
