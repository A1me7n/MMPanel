package api

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"mmpanel/internal/monitor"
)

func TestRTTMatchesOutstandingPingOnce(t *testing.T) {
	c := &agentConn{sentPing: time.Now().Add(-5 * time.Millisecond)}
	key := strconv.FormatInt(c.sentPing.UnixNano(), 10)
	c.receivePong("unexpected")
	if c.latestRTT(time.Now()) != nil {
		t.Fatal("unexpected pong was accepted")
	}
	c.receivePong(key)
	measured := c.latestRTT(time.Now())
	if measured == nil || *measured < 5 {
		t.Fatal("no RTT after matching pong")
	}
	received := c.pongAt
	c.receivePong(key)
	if !c.pongAt.Equal(received) {
		t.Fatal("a duplicate pong refreshed the measurement")
	}
	if c.latestRTT(received.Add(rttLifetime+time.Second)) != nil {
		t.Fatal("expired RTT was retained")
	}
	old := &agentConn{sentPing: time.Now().Add(-2 * rttLifetime)}
	old.receivePong(strconv.FormatInt(old.sentPing.UnixNano(), 10))
	if old.latestRTT(time.Now()) != nil {
		t.Fatal("accepted a late pong")
	}
}

func TestRTTInSamples(t *testing.T) {
	client := newTestClient(t)
	client.login()
	a := client.app
	server, err := a.st.CreateServer("test", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	c := &agentConn{srvID: server.ID, pongAt: time.Now(), rtt: 12500 * time.Microsecond}
	a.hub.Set(c)
	fake := 9999.0
	a.acceptSample(c, monitor.Sample{RTT: &fake})
	saved, err := a.st.SampleHistory(server.ID, 0)
	if err != nil || len(saved) != 1 || saved[0].RTT == nil || *saved[0].RTT != 12.5 {
		t.Fatalf("missing controller RTT in persisted history: %+v, %v", saved, err)
	}
	c.pongAt = time.Now().Add(-2 * rttLifetime)
	var result struct{ Data []nodeStatus }
	rec := client.request("GET", "/api/monitor", nil, 200)
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Data) != 1 || result.Data[0].RTT != nil || result.Data[0].Latest == nil || result.Data[0].Latest.RTT != nil {
		t.Fatal("stale measurement leaked into live status")
	}
	c.samples[0].At -= 3
	a.acceptSample(c, monitor.Sample{RTT: &fake})
	if len(c.samples) != 2 || c.samples[1].RTT != nil || *c.samples[0].RTT != 12.5 {
		t.Fatal("agent supplied an RTT or an old sample was changed")
	}
	// Old database payloads have no RTT and must round-trip as missing, not zero.
	var legacy monitor.Sample
	if err := json.Unmarshal([]byte(`{"at":1,"cpu":5}`), &legacy); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["rtt_ms"]; ok || legacy.RTT != nil || legacy.CPU != 5 {
		t.Fatal("legacy samples must omit RTT")
	}
}
