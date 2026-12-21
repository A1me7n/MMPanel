package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/monitor"
	"mmpanel/internal/store"
)

func TestFleetMetadata(t *testing.T) {
	c := newTestClient(t)
	s, err := c.app.st.CreateServer("test", "")
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("/api/servers/%d/meta", s.ID)
	c.request("POST", "/api/monitor/locate", nil, 401)
	c.login()
	c.request("POST", "/api/monitor/locate", map[string]any{"ip": "8.8.8.8"}, 400)
	for _, ip := range []string{"192.168.1.1", "127.0.0.1", "::ffff:127.0.0.1", "localhost", "https://example.test", "2001:db8::1", "fe80::1%eth0", ""} {
		c.request("POST", "/api/monitor/locate", map[string]any{"ip": ip, "consent": true}, 400)
	}
	for k, v := range map[string]any{"mode": "invalid", "threshold": 101, "quota_gib": -1, "reset_day": 32, "latitude": -91, "longitude": nil, "location": strings.Repeat("长", 81)} {
		f := map[string]any{"mode": "total", "reset_day": 5, "threshold": 50, "latitude": 0, "longitude": 0}
		f[k] = v
		c.request("PUT", url, map[string]any{"fleet": f}, 400)
	}
	f := map[string]any{"mode": "upload", "reset_day": 31, "threshold": 90, "quota_gib": 2048, "location": "  equator ", "latitude": 0, "longitude": 0}
	c.request("PUT", url, map[string]any{"fleet": f}, 200)
	c.request("PUT", url, map[string]any{"group": "legacy"}, 200)
	var body struct{ Data []nodeStatus }
	if err := json.Unmarshal(c.request("GET", "/api/monitor", nil, 200).Body.Bytes(), &body); err != nil || len(body.Data) != 1 {
		t.Fatal(err)
	}
	x := body.Data[0]
	if x.Fleet == nil || x.Fleet.Latitude == nil || *x.Fleet.Latitude != 0 || x.Fleet.Longitude == nil || *x.Fleet.Longitude != 0 ||
		x.Fleet.Location != "equator" || x.Fleet.QuotaGiB != 2048 || x.Group != "legacy" {
		t.Fatal(x)
	}
}

func TestFleetLocate(t *testing.T) {
	ip := netip.MustParseAddr("2001:4860:4860::8888")
	for _, test := range []struct {
		body   string
		status int
		valid  bool
	}{
		{`{"success":true,"ip":"2001:4860:4860::8888","latitude":0,"longitude":1,"country":"A","city":"B"}`, 200, true},
		{`{"success":true,"ip":"2001:4860:4860::8888","latitude":99,"longitude":1}`, 200, false},
		{`{"success":true,"ip":"2001:4860:4860::8888","latitude":0}`, 200, false},
		{`{"success":true,"ip":"1.1.1.1","latitude":0,"longitude":1}`, 200, false},
		{"", 302, false}, {"", 429, false},
	} {
		calls := 0
		tr := func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Scheme != "https" || r.URL.Host != "ipwho.is" || r.URL.Path != "/"+ip.String() || r.Header.Get("Cookie") != "" {
				t.Fatal(r.URL)
			}
			return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body)), Header: http.Header{"Location": {"https://example.test"}}}, nil
		}
		loc, err := locateFleetIP(context.Background(), ip, tr)
		if calls != 1 || (err == nil) != test.valid || test.valid && loc.Location != "A B" {
			t.Fatal(calls, loc, err)
		}
	}
}

func TestFleetNotices(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	srv, err := st.CreateServer("east", "")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	exp := t0.Add(8 * 24 * time.Hour).Unix()
	// An offline server can still need renewal reminders.
	if err := st.SaveServerMeta(srv.ID, store.ServerMeta{ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	check := func(day, n int, want string) {
		t.Helper()
		lines, err := c.app.fleetNotices(t0.AddDate(0, 0, day))
		if err != nil || len(lines) != n || !strings.Contains(strings.Join(lines, " "), want) {
			t.Fatal(day, lines, err)
		}
	}
	check(0, 0, "")
	c.app.checkFleetAlerts(t0.AddDate(0, 0, 1)) // No channel configured yet.
	check(1, 1, "7 天内")
	check(1, 0, "")
	f := store.FleetSettings{Mode: "upload", Threshold: 80, QuotaGiB: 10, ResetDay: 1}
	if err := st.SaveFleet(srv.ID, store.ServerMeta{ExpiresAt: exp}, &f); err != nil {
		t.Fatal(err)
	}
	add := func(sec int64, tx uint64) {
		if err := st.RecordFleetSample(srv.ID, monitor.Sample{At: t0.Unix() + sec, RxBytes: 1, TxBytes: tx << 30}); err != nil {
			t.Fatal(err)
		}
	}
	add(86401, 1)
	add(86461, 9)
	check(2, 1, "80%")
	check(3, 0, "")
	add(4*86400, 11)
	check(5, 2, "100%")
	check(5, 0, "")
	check(7, 1, "1 天内")
	check(8, 0, "")
	add(28*86400, 11)
	add(28*86400+60, 20)
	check(29, 1, "80%")
	check(29, 0, "")
}
