package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestAgentOpsOptOut(t *testing.T) {
	const endpoint = "wss://example.com/agent/ws"
	var ops agentRuntime
	if ops.capabilities(endpoint, true) != nil {
		t.Fatal("monitor advertised administration")
	}
	t.Setenv("MMPANEL_AGENT_UPDATE", "0")
	t.Setenv("MMPANEL_AGENT_PROBE", "0")
	caps := ops.capabilities(endpoint, false)
	if caps.Panel != "" || caps.Upgrade {
		t.Fatal("Agent ignored local opt-out")
	}
	t.Setenv("MMPANEL_AGENT_PROBE", "1")
	caps = ops.capabilities(endpoint, false)
	if caps.Panel != "example.com" {
		t.Fatal("no panel probe capability")
	}
	ops.lastProbe = time.Now()
	called := false
	ops.probe(caps, endpoint, "limited", func(v any) error {
		called = true
		if v.(map[string]any)["ok"] != false {
			t.Error("rate limit ignored")
		}
		return nil
	})
	if !called {
		t.Fatal("no rate-limit acknowledgement")
	}
}

func TestAgentTrialNeedsExplicitHandshake(t *testing.T) {
	up := websocket.Upgrader{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(map[string]string{"type": strings.TrimPrefix(r.URL.Path, "/")})
	}))
	defer ts.Close()
	saved := false
	ops := agentRuntime{ready: func() error { saved = true; return nil }, timer: time.NewTimer(time.Minute)}
	defer ops.timer.Stop()
	for _, typ := range []string{"status", "agent-ready"} {
		c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/"+typ, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = ops.confirmTrial(c)
		c.Close()
		if saved != (typ == "agent-ready") || saved != (err == nil) {
			t.Fatal("bad trial outcome", typ, err)
		}
	}
}
