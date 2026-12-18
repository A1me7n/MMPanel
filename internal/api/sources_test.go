package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

const sampleSource = "https://feed.example.org/profiles/private-feed?token=private-token"
const sampleLine = "trojan://private-client@one.example.org:443#One"

func TestSourcePreviewAndPublication(t *testing.T) {
	c := newTestClient(t)
	const base = "/api/sources"
	c.request("GET", base, nil, 401)
	c.request("POST", base+"/preview", nil, 401)
	c.request("POST", base+"/1/refresh", nil, 401)
	c.login()
	calls := 0
	body := sampleLine + "\n" + sampleLine + "\n" + "hy2://private-client@two.example.org:8443#Two"
	var failure error
	c.app.sources.fetch = func(ctx context.Context, raw string) ([]sub.Imported, int, error) {
		calls++
		if failure != nil {
			return nil, 0, failure
		}
		return sub.ParseSource([]byte(body))
	}
	check := func(verb, path string, in any, status int) []byte {
		t.Helper()
		r := c.request(verb, path, in, status)
		if strings.Contains(r.Body.String(), "private-") || !strings.Contains(r.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("private fields in source response")
		}
		return r.Body.Bytes()
	}
	check("POST", base+"/preview", map[string]any{"url": "https://127.0.0.1/no"}, 400)
	if calls != 0 {
		t.Fatal("unsafe URL reached fetcher")
	}
	var preview struct{ Data sourcePreview }
	raw := check("POST", base+"/preview", map[string]any{"url": sampleSource}, 200)
	if err := json.Unmarshal(raw, &preview); err != nil || preview.Data.Count != 2 || preview.Data.Skipped != 1 || len(preview.Data.Nodes) != 2 || preview.Data.Checksum == "" || preview.Data.Host != "feed.example.org" {
		t.Fatal("bad preview")
	}
	if rows, err := c.app.st.ListImports(); err != nil || len(rows) > 0 {
		t.Fatal("preview saved links")
	}
	create := map[string]any{"name": "Daily", "url": sampleSource + "changed", "interval_hours": 6, "checksum": preview.Data.Checksum}
	check("POST", base, create, 409)
	create["url"] = sampleSource
	var added struct{ Data sourceSummary }
	if err := json.Unmarshal(check("POST", base, create, 200), &added); err != nil || added.Data.ID == 0 || added.Data.Count != 2 || added.Data.LastSuccess == 0 || calls != 1 {
		t.Fatal("expected one fetch followed by commit")
	}
	check("POST", base, create, 409)
	delete(create, "checksum")
	check("POST", base, create, 409)
	id := added.Data.ID
	path := fmt.Sprintf("%s/%d", base, id)
	check("GET", base, nil, 200)
	check("GET", "/api/imports", nil, 200)
	check("DELETE", path, map[string]any{"confirm": false}, 400)
	rows, err := c.app.st.SourceImports(id)
	if err != nil || len(rows) != 2 || !rows[0].SourceEnabled || rows[0].SourceName != "Daily" {
		t.Fatal("saved nodes missing")
	}
	node := fmt.Sprintf("/api/imports/%d", rows[0].ID)
	check("PUT", node, map[string]any{"name": "rename"}, 409)
	check("DELETE", node, nil, 409)
	feed := func(s store.Subscription) string {
		t.Helper()
		rec := c.request("GET", "/sub/"+s.Token+"?format=v2ray", nil, 200)
		b, err := base64.StdEncoding.DecodeString(rec.Body.String())
		if err != nil {
			t.Fatal("subscription encoding")
		}
		return string(b)
	}
	createSub := func(payload map[string]any) store.Subscription {
		t.Helper()
		payload["name"] = "Test"
		return subResponse(t, c.request("POST", "/api/subscriptions", payload, 200).Body.Bytes())
	}
	if feed(createSub(map[string]any{})) != "" {
		t.Fatal("implicit publication of source data")
	}
	check("POST", "/api/subscriptions", map[string]any{"name": "bad", "source_ids": []int64{98765}}, 400)
	group := createSub(map[string]any{"source_ids": []int64{id}, "imports_only": true, "import_ids": []int64{rows[0].ID}})
	single := createSub(map[string]any{"imports_only": true, "import_ids": []int64{rows[0].ID}})
	if feed(single) != sampleLine || len(strings.Split(feed(group), "\n")) != 2 {
		t.Fatal("selection or deduplication failed")
	}
	check("PUT", node, map[string]bool{"enabled": false}, 200)
	body = "hy2://private-client@two.example.org:8443#Renamed\n" + "trojan://rotated@one.example.org:443#One\n" + "vless://demo@new.example.org:443#New"
	check("POST", path+"/refresh", nil, 200)
	after, err := c.app.st.SourceImports(id)
	if err != nil || len(after) != 3 || after[0].ID != rows[1].ID || after[1].ID != rows[0].ID || after[1].Enabled || feed(single) != "" {
		t.Fatal("order, stable IDs or disabled flag changed")
	}
	check("PUT", node, map[string]bool{"enabled": true}, 200)
	if !strings.Contains(feed(single), "rotated") || !strings.Contains(feed(group), "new.example.org") {
		t.Fatal("source subscription did not update")
	}
	saved := feed(group)
	failure = errors.New("upstream error: " + sampleSource)
	check("POST", path+"/refresh", nil, 400)
	check("PUT", path, map[string]any{"name": "changed", "url": sampleSource + "changed"}, 400)
	check("GET", base, nil, 200)
	current, err := c.app.st.GetSource(id)
	if err != nil || current.Error == "" || current.URL != sampleSource || current.Name != "Daily" || current.NextRefresh-current.LastTry != 900 || feed(group) != saved {
		t.Fatal("failed refresh mutated saved snapshot or leaked error")
	}
	failure = nil
	body = ""
	check("POST", path+"/refresh", nil, 400)
	if feed(group) != saved {
		t.Fatal("empty response replaced working snapshot")
	}
	check("PUT", path, map[string]bool{"enabled": false}, 200)
	check("POST", path+"/refresh", nil, 409)
	if feed(group) != "" || feed(single) != "" {
		t.Fatal("disabled source still published")
	}
	check("PUT", path, map[string]bool{"enabled": true}, 200)
	if feed(group) != saved {
		t.Fatal("could not re-enable source")
	}
	body = "trojan://rotated@different.example.org:443#One"
	check("POST", path+"/refresh", nil, 200)
	if feed(single) != "" || feed(group) != body {
		t.Fatal("manual selection moved to unrelated endpoint")
	}
	check("DELETE", path, map[string]bool{"confirm": true}, 200)
	if feed(group) != "" {
		t.Fatal("deleted source still published")
	}
	if list, err := c.app.st.ListImports(); err != nil || len(list) > 0 {
		t.Fatal("orphaned source rows")
	}
}

func TestSourceSchedulingAndBackoff(t *testing.T) {
	c := newTestClient(t)
	c.login()
	callCount := 0
	c.app.sources.fetch = func(context.Context, string) ([]sub.Imported, int, error) {
		callCount++
		return sub.ParseSource([]byte(sampleLine))
	}
	c.request("POST", "/api/sources", map[string]any{"name": "test", "url": sampleSource, "interval_hours": 1}, 200)
	list, err := c.app.st.ListSources()
	if err != nil || len(list) != 1 {
		t.Fatal("missing source")
	}
	x := list[0]
	due := time.Now().Unix()
	x.NextRefresh = due
	if err := c.app.st.SaveSource(&x, nil); err != nil {
		t.Fatal(err)
	}
	c.app.refreshDueSources(due - 1)
	c.app.updating.Store(true)
	c.app.refreshDueSources(due)
	c.app.updating.Store(false)
	c.app.writes.Lock()
	c.app.refreshDueSources(due)
	c.app.writes.Unlock()
	if !c.app.sources.begin(x.ID) {
		t.Fatal("refresh lock held")
	}
	c.app.refreshDueSources(due)
	c.request("POST", fmt.Sprintf("/api/sources/%d/refresh", x.ID), nil, 409)
	c.app.sources.end(x.ID)
	if callCount != 1 {
		t.Fatal("unexpected scheduled request")
	}
	c.app.refreshDueSources(due)
	c.app.refreshDueSources(due)
	if callCount != 2 {
		t.Fatal("expected exactly one scheduled refresh")
	}
	for i, want := range []int64{3600, 900, 1800, 3600, 3600} {
		x.Failures = i
		if nextSourceTime(&x, 0) != want {
			t.Fatal("unexpected retry delay")
		}
	}
	x.IntervalHours = 0
	if nextSourceTime(&x, 0) != 0 || sourceDue(&x, due) {
		t.Fatal("manual-only refresh scheduled")
	}
}

func TestSourceSelectionDoesNotMigrateAmbiguousIDs(t *testing.T) {
	old := []store.ImportedNode{{ID: 5, Link: sampleLine}, {ID: 9, Link: strings.Replace(sampleLine, "private-client", "other", 1)}}
	rotated, err := sub.ParseImport(strings.Replace(sampleLine, "private-client", "rotated", 1))
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		previous []store.ImportedNode
		rotate   bool
	}{{old, true}, {old[:1], false}} {
		if matchSourceRows(pair.previous, []sub.Imported{rotated}, pair.rotate)[0].ID != 0 {
			t.Fatal("silent reassignment")
		}
	}
}
