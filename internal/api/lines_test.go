package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

// newTestClient registers the real routes without starting any scheduled jobs.
// Use a schedule for valid requests and only exercise rejected manual runs.
func TestLineScheduleAndFingerprints(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	const path = "/api/lines"
	c.request("GET", path, nil, 401)
	c.request("POST", path, nil, 401)
	c.login()
	s, err := st.CreateServer("lab", "192.0.2.12")
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Enabled: true, Name: "managed", Protocol: "vless", Port: 10443, Params: `{"uuid":"private-client"}`})
	if err != nil {
		t.Fatal(err)
	}
	x := store.ImportedNode{Name: "external", Enabled: true, Link: "trojan://private-external@192.0.2.14:443#Lab"}
	save := func(node *store.ImportedNode) {
		t.Helper()
		p, err := sub.ParseImport(node.Link)
		if err != nil {
			t.Fatal(err)
		}
		if err = st.SaveImport(node, p.Fingerprint()); err != nil {
			t.Fatal(err)
		}
	}
	save(&x)
	udp := store.ImportedNode{Name: "quic", Enabled: true, Link: "hy2://private-password@192.0.2.16:8443#UDP"}
	save(&udp)
	nk, ek, uk := lineKey(false, in.ID), lineKey(true, x.ID), lineKey(true, udp.ID)
	get := func() (map[string]lineView, linePlan) {
		t.Helper()
		response := c.request("GET", path, nil, 200)
		for _, secret := range []string{"private-", s.Token, "trojan://", "192.0.2."} {
			if strings.Contains(response.Body.String(), secret) {
				t.Fatal("quality view exposed a private link, endpoint, or secret")
			}
		}
		var data struct {
			Data     []lineView
			Schedule linePlan
		}
		if err := json.Unmarshal(response.Body.Bytes(), &data); err != nil || len(data.Data) != 3 {
			t.Fatal("missing line views")
		}
		rows := map[string]lineView{}
		for _, l := range data.Data {
			rows[l.Key] = l
		}
		return rows, data.Schedule
	}
	rows, _ := get()
	if rows[nk].Reason == "" || rows[nk].Stamp != "" || rows[uk].Stamp != "" || rows[uk].Reason == "" || rows[ek].Stamp == "" {
		t.Fatal("draft, UDP or available external status incorrect")
	}
	publish := func() {
		t.Helper()
		p, err := c.app.serverConfig(s.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.snapshot.AppliedAt = time.Now().Unix()
		if err := st.RecordDeployment(s.ID, store.DeploymentReceipt{At: p.snapshot.AppliedAt, Version: p.snapshot.Version, OK: true}, &p.snapshot); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	rows, _ = get()
	want := map[string]string{nk: rows[nk].Stamp, ek: rows[ek].Stamp}
	if want[nk] == "" || want[nk] == want[ek] {
		t.Fatal("missing distinct stamps")
	}
	original, err := c.app.lines()
	if err != nil {
		t.Fatal(err)
	}
	var queued lineView
	for _, line := range original {
		if line.Key == ek {
			queued = line
		}
	}
	if !c.app.externalLineCurrent(queued) {
		t.Fatal("registered target failed queue validation")
	}
	post := func(body any, status int) {
		t.Helper()
		policyRequest(c, "POST", path, policyOrigin, body, status)
	}
	schedule := func(minutes int, targets map[string]string) map[string]any {
		return map[string]any{"action": "schedule", "minutes": minutes, "confirm": true, "targets": targets}
	}
	policyRequest(c, "POST", path, "https://other.example", schedule(15, want), 403)
	post(map[string]any{"action": "schedule", "minutes": 5, "targets": want}, 400)
	post(map[string]any{"action": "schedule", "minutes": 5, "targets": want, "confirm": true, "address": "127.0.0.1"}, 400)
	post(schedule(1, want), 400)
	post(schedule(15, nil), 400)
	tooMany := map[string]string{}
	for i := 0; i < 25; i++ {
		tooMany[fmt.Sprint(i)] = "fake"
	}
	post(schedule(15, tooMany), 400)
	post(schedule(15, map[string]string{uk: ""}), 409)
	post(schedule(15, map[string]string{nk: want[nk], ek: "changed"}), 409)
	post(map[string]any{"action": "role", "key": nk, "role": "bad"}, 400)
	post(map[string]any{"action": "role", "key": nk, "role": "off"}, 200)
	post(schedule(15, want), 409)
	post(map[string]any{"action": "role", "key": nk, "role": "main"}, 200)
	post(schedule(15, want), 200)
	rows, plan := get()
	if plan.Minutes != 15 || len(plan.Targets) != 2 || plan.Targets[nk] != want[nk] || rows[nk].Role != "main" {
		t.Fatal("saved plan or role mismatch")
	}
	q := &c.app.line
	q.mu.Lock()
	q.busy = true
	q.mu.Unlock()
	post(schedule(5, want), 409)
	q.mu.Lock()
	q.busy, q.last = false, time.Now()
	q.mu.Unlock()
	manual := map[string]any{"action": "run", "targets": map[string]string{ek: want[ek]}, "confirm": true}
	post(manual, 429)
	q.mu.Lock()
	q.last = time.Time{}
	q.mu.Unlock()
	now := time.Now().Unix()
	for key, stamp := range want {
		if err := st.SaveLineSample(key, stamp, store.LineSample{At: now, Result: "tcp", TCP: 12, Latency: -1}); err != nil {
			t.Fatal(err)
		}
	}
	post(manual, 429)
	in.Port++
	if item := c.app.lineTask(time.Now()); item.State != "ok" || item.NextAt != now+15*60 {
		t.Fatal("line task timing", item)
	}
	if err := st.UpdateInbound(in); err != nil {
		t.Fatal(err)
	}
	rows, _ = get()
	if rows[nk].Stamp != want[nk] || len(rows[nk].History) != 1 {
		t.Fatal("unpublished edit displaced the live target")
	}
	publish()
	x.Link = "trojan://private-external@192.0.2.14:8443#Lab"
	save(&x)
	if c.app.externalLineCurrent(queued) {
		t.Fatal("queued external test retained permission after target change")
	}
	// A stale queued managed test must be rejected before any connection.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, code, _ := c.app.diagnoseRevision(ctx, s.ID, in.ID, want[nk]); code != 409 {
		t.Fatal("queued managed test followed a newer deployment")
	}
	rows, plan = get()
	if rows[nk].Stamp == want[nk] || rows[ek].Stamp == want[ek] || len(rows[nk].History) != 0 || len(rows[ek].History) != 0 {
		t.Fatal("changed targets reused stale revisions or samples")
	}
	if selected := selectLines([]lineView{rows[nk], rows[ek]}, plan.Targets, time.Now(), 0); len(selected) != 0 {
		t.Fatal("a saved authorization followed a target change")
	}
	post(schedule(5, want), 409)
	post(schedule(0, nil), 200)
	_, plan = get()
	if plan.Minutes != 0 || len(plan.Targets) != 0 {
		t.Fatal("disabled plan retains targets")
	}
	if err := st.SetSetting(store.LineScheduleKey, `{"minutes":2}`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.app.linePlan(); err == nil {
		t.Fatal("corrupt schedule accepted")
	}
}

func TestLineSampleHistoryAndCooldown(t *testing.T) {
	st := newTestClient(t).app.st
	now := time.Now().Unix()
	save := func(stamp string, at int64, latency int64) {
		t.Helper()
		if err := st.SaveLineSample("e1", stamp, store.LineSample{At: at, Latency: latency, TCP: 20, Result: "pass"}); err != nil {
			t.Fatal(err)
		}
	}
	save("a", now-86410, 99)
	save("a", now-120, 37)
	save("a", now-20, 40)
	samples, err := st.LineSamples(map[string]string{"e1": "a"})
	h := samples["e1"]
	if err != nil || len(h) != 2 || h[0].Latency != 40 || h[1].Latency != 37 || h[0].TCP != 20 {
		t.Fatal("24-hour history or order incorrect")
	}
	list := []lineView{{Key: "e1", Stamp: "a", History: h}, {Key: "n1", Stamp: "b"}, {Key: "n2", Stamp: "c", Role: "off"}, {Key: "e2", Stamp: "d", Reason: "disabled"}}
	want := map[string]string{"e1": "a", "n1": "b", "n2": "c", "e2": "d"}
	if actual := selectLines(list, want, time.Unix(now, 0), time.Minute); len(actual) != 1 || actual[0].Key != "n1" {
		t.Fatal("cooldown or disabled targets ignored")
	}
	if actual := selectLines(list, want, time.Unix(now+40, 0), time.Minute); len(actual) != 2 {
		t.Fatal("exact cooldown boundary")
	}
	save("b", now, 52)
	if samples, err = st.LineSamples(map[string]string{"e1": "a"}); err != nil || len(samples) != 0 {
		t.Fatal("stale target data retained")
	}
	if samples, err = st.LineSamples(map[string]string{"e1": "b"}); err != nil || len(samples["e1"]) != 1 || samples["e1"][0].Latency != 52 {
		t.Fatal("missing current result")
	}
	_, err = st.DB().Exec(`WITH RECURSIVE sample(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM sample WHERE i<1441)
		INSERT INTO line_samples(target,stamp,at,tcp,latency,result,detail)
		SELECT 'n1','c',?,i,-1,'tcp','test' FROM sample`, now)
	if err != nil {
		t.Fatal(err)
	}
	samples, err = st.LineSamples(map[string]string{"n1": "c"})
	if err != nil || len(samples["n1"]) != 1440 || samples["n1"][0].TCP != 1441 || samples["n1"][1439].TCP != 2 {
		t.Fatal("per-target history cap or order incorrect")
	}
}

func TestExternalLinePinsPublicIPAndSendsNothing(t *testing.T) {
	for _, host := range []string{"Edge.Example.ORG.", "[2606:4700:4700::1111]"} {
		t.Run(host, func(t *testing.T) {
			lookup, dials := 0, 0
			var peer net.Conn
			n := sourceNetwork{
				lookup: func(ctx context.Context, network, target string) ([]netip.Addr, error) {
					lookup++
					if network != "ip" || target != "edge.example.org." {
						t.Fatal("unexpected DNS query")
					}
					return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
				},
				dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					dials++
					pinned := "1.1.1.1:443"
					if strings.HasPrefix(host, "[") {
						pinned = host + ":443"
					}
					if network != "tcp" || address != pinned {
						t.Fatal("unvalidated dial destination")
					}
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > 5*time.Second {
						t.Fatal("missing probe deadline")
					}
					var client net.Conn
					client, peer = net.Pipe()
					client.SetDeadline(time.Now().Add(time.Second))
					t.Cleanup(func() { client.Close(); peer.Close() })
					return client, nil
				},
			}
			p := externalLine(context.Background(), lineView{host: host, port: 443}, n)
			if dials != 1 || (strings.HasPrefix(host, "[") && lookup != 0 || !strings.HasPrefix(host, "[") && lookup != 1) ||
				p.Result != "tcp" || p.TCP < 0 || p.Latency != -1 {
				t.Fatal("unexpected DNS, dial count, or protocol claim")
			}
			peer.SetReadDeadline(time.Now().Add(time.Second))
			if size, err := peer.Read(make([]byte, 1)); size != 0 || err != io.EOF {
				t.Fatal("probe sent application data or left connection open")
			}
		})
	}
	failure := sourceNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("sensitive transport error")
	}}
	p := externalLine(context.Background(), lineView{host: "1.1.1.1", port: 443}, failure)
	if p.Result != "fail" || p.Latency != -1 || p.TCP != -1 || strings.Contains(p.Detail, "sensitive") {
		t.Fatal("connection failure leaked details or reported latency")
	}
}

func TestExternalLineRejectsLocalAndReservedTargets(t *testing.T) {
	ctx := context.WithValue(context.Background(), sourceBlockedHosts{}, map[string]bool{"panel.example.org": true, "8.8.8.8": true})
	n := sourceNetwork{
		local: map[netip.Addr]bool{netip.MustParseAddr("9.9.9.9"): true},
		dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("blocked endpoint reached dialer")
			return nil, nil
		},
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			t.Fatal("unexpected lookup")
			return nil, nil
		},
	}
	blocked := func(host string, port int) {
		t.Helper()
		p := externalLine(ctx, lineView{host: host, port: port}, n)
		if p.Result != "unknown" || p.TCP != -1 || p.Latency != -1 {
			t.Fatalf("did not reject %q", host)
		}
	}
	for _, host := range []string{"", "127.0.0.1", "0.0.0.0", "10.1.2.3", "172.16.0.12", "192.168.0.10", "100.64.1.1", "169.254.169.254", "168.63.129.16", "192.0.2.1", "203.0.113.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "::1", "::ffff:127.0.0.1", "[fd00::1]", "fe80::1", "2001:db8::10", "2002::1", "64:ff9b::1", "9.9.9.9", "8.8.8.8", "PANEL.Example.ORG."} {
		blocked(host, 443)
	}
	blocked("1.1.1.1", 0)
	blocked("1.1.1.1", 65536)
	for _, addr := range []string{"127.0.0.1", "9.9.9.9", "::ffff:8.8.8.8", "2001:db8::9"} {
		n.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr(addr)}, nil
		}
		blocked("mixed.example.org", 443)
	}
}
