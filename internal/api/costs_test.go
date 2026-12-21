package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/monitor"
	"mmpanel/internal/store"
)

func TestServerCostsAndFleetExpiry(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/costs", nil, 401)
	c.request("PUT", "/api/costs/1", nil, 401)
	c.login()
	st := c.app.st
	s, err := st.CreateServer("One", "node.example.org")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/costs/%d", s.ID)
	now := time.Now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, time.UTC)
	f := store.FleetSettings{Mode: "upload", ResetDay: 1, Threshold: 80, QuotaGiB: 100}
	if err := st.SaveFleet(s.ID, store.ServerMeta{Group: "East", Note: "test"}, &f); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := st.RecordFleetSample(s.ID, monitor.Sample{At: day.Unix() + int64(i), RxBytes: uint64(1+i*6) << 30, TxBytes: uint64(1+i*2) << 30}); err != nil {
			t.Fatal(err)
		}
	}
	list := func() store.CostRow {
		t.Helper()
		raw := c.request("GET", "/api/costs", nil, 200).Body.String()
		var result struct{ Data []store.CostRow }
		if strings.Contains(raw, s.Token) || strings.Contains(raw, s.Address) || json.Unmarshal([]byte(raw), &result) != nil || len(result.Data) != 1 {
			t.Fatal("invalid or sensitive asset response")
		}
		return result.Data[0]
	}
	initial := list()
	if initial.PriceCents != nil || initial.CostPerGiB != nil || initial.Usage != 2<<30 {
		t.Fatal("expected unknown cost and real upload counters")
	}
	expiry := now.Add(48 * time.Hour).Unix()
	body := map[string]any{"provider": "Example", "purchased_on": "2024-02-29", "price_cents": 3000, "cycle_months": 3, "currency": "usd", "management_url": "https://provider.example.org/client?id=12", "expires_at": expiry, "expected_expires_at": 0}
	c.request("PUT", path, body, 200)
	x := list()
	if x.Currency != "USD" || *x.AnnualCents != 12000 || x.CostPerGiB == nil || *x.CostPerGiB != 5 || x.ExpiresAt != expiry || x.Group != "East" || x.Mode != "upload" {
		t.Fatalf("wrong asset calculation %+v", x)
	}
	meta, err := st.ListServerMeta()
	if err != nil || meta[s.ID].Note != "test" || meta[s.ID].ExpiresAt != expiry {
		t.Fatal("lost server metadata")
	}
	for i := range 2 {
		alerts, err := c.app.fleetNotices(now)
		if err != nil || len(alerts) != 1-i || i == 0 && !strings.Contains(alerts[0], "3 天内到期") {
			t.Fatal("asset not linked to existing expiry reminders")
		}
	}
	body["provider"] = "Stale"
	c.request("PUT", path, body, 409)
	if list().Provider != "Example" {
		t.Fatal("stale edit changed cost")
	}
	delete(body, "expected_expires_at")
	delete(body, "expires_at")
	for _, tc := range []struct {
		months         int
		amount, annual int64
	}{{1, 123, 1476}, {12, 456, 456}, {12, 0, 0}} {
		body["price_cents"], body["cycle_months"] = tc.amount, tc.months
		c.request("PUT", path, body, 200)
		if got := list(); got.AnnualCents == nil || *got.AnnualCents != tc.annual || got.ExpiresAt != expiry {
			t.Fatal("invalid annual cost or overwritten expiry")
		}
	}
	c.request("PUT", "/api/costs/999999", body, 404)
	if err := st.DeleteServer(s.ID); err != nil {
		t.Fatal(err)
	}
	if st.GetSetting(fmt.Sprintf("server_cost:%d", s.ID)) != "" {
		t.Fatal("deleted server retained costs")
	}
}

func TestCostValidation(t *testing.T) {
	for _, bad := range []string{"http://example.org", "javascript:alert(1)", "https://user:secret@example.org", "https://example.org/%0a", "https://example.org:70000", "https://", "https://example.org\\@other.org", "https://:443"} {
		if validCostURL(bad) {
			t.Errorf("unsafe URL %q", bad)
		}
	}
	for _, good := range []string{"", "https://provider.example.org/account", "https://example.org:8443/client?id=2"} {
		if !validCostURL(good) {
			t.Errorf("rejected URL %q", good)
		}
	}
	c := newTestClient(t)
	c.login()
	for _, bad := range []map[string]any{
		{"price_cents": -1}, {"price_cents": 100, "currency": "USD", "cycle_months": 2}, {"price_cents": 10, "cycle_months": 1},
		{"provider": "name\nsecret"}, {"currency": "US$"}, {"management_url": "file:///secret"}, {"purchased_on": "2025-02-29"}, {"expires_at": -2}, {"unknown": 1},
	} {
		c.request("PUT", "/api/costs/1", bad, 400)
	}
}

func TestTrafficServerFilterAndIdenticalInboundNames(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/traffic/daily", nil, 401)
	c.login()
	st := c.app.st
	day := time.Now().Format(time.DateOnly)
	ids := []int64{}
	for i := range 2 {
		s, err := st.CreateServer("Same", "example.org")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID)
		if err := st.AddDailyTraffic(day, s.ID, "Same", "", int64(100+i), 300); err != nil {
			t.Fatal(err)
		}
		if err := st.AddDailyTraffic(day, s.ID, "", "alice", int64(10+i), 20); err != nil {
			t.Fatal(err)
		}
	}
	report := func(id int64) store.TrafficReport {
		path := "/api/traffic/daily?days=7"
		if id != 0 {
			path += fmt.Sprintf("&server_id=%d", id)
		}
		var x store.TrafficReport
		raw := c.request("GET", path, nil, 200).Body.Bytes()
		if json.Unmarshal(raw, &x) != nil || strings.Contains(string(raw), "example.org") || strings.Contains(string(raw), "token") {
			t.Fatal("invalid report")
		}
		return x
	}
	all := report(0)
	if len(all.Servers) != 2 || len(all.Inbounds) != 2 || all.Inbounds[0].ServerID == all.Inbounds[1].ServerID || all.Totals[0].Up != 201 || all.Users[0].Up != 21 || all.Servers[0].Up != 101 {
		t.Fatalf("wrong aggregate %+v", all)
	}
	one := report(ids[0])
	if len(one.Inbounds) != 1 || one.Inbounds[0].ServerID != ids[0] || one.Totals[0].Up != 100 || one.Users[0].Up != 10 {
		t.Fatalf("bad server scope %+v", one)
	}
	if err := st.DeleteServer(ids[1]); err != nil {
		t.Fatal(err)
	}
	deleted := report(ids[1])
	if len(deleted.Servers) == 0 || deleted.Servers[0].Name != "已删除的服务器" || deleted.Totals[0].Up != 101 {
		t.Fatal("missing deleted server history")
	}
	for _, s := range []string{"-1", "xyz", "0", "1.5"} {
		c.request("GET", "/api/traffic/daily?server_id="+s, nil, 400)
	}
}
