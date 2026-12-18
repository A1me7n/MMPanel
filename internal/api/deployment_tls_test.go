package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/sb"
	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

func TestDeploymentFailureTLSVersionGuard(t *testing.T) {
	draft := &deploymentPlan{
		snapshot: store.Deployment{Version: "old"},
		config: xray.BuildConfig([]xray.InboundSpec{
			{Protocol: "vless", Port: 21001, Security: "reality"},
			{Protocol: "trojan", Port: 21002, Security: "tls"},
			{Protocol: "vless", Port: 21003, Security: "tls", CertName: "site"},
		}),
		singbox: sb.BuildConfig([]xray.InboundSpec{
			{Protocol: "hysteria2", Port: 22001, Security: "tls", Password: "never-show"},
			{Protocol: "tuic", Port: 22002, Security: "tls", CertName: "site"},
			{Protocol: "anytls", Port: 22003, Security: "tls"},
		}),
	}
	for _, tc := range []struct {
		version, reason string
		want, exclude   []string
	}{
		{"old", "sing-box 配置校验失败，请检查节点日志", []string{"UDP 22001", "TCP 22003", "尚未确认", "/usr/local/etc/xray/cert.crt", "/usr/local/etc/xray/cert.key", "编辑节点", "SNI"}, []string{"2100", "22002", "未找到", "never-show"}},
		{"old", "xray 配置校验失败，请检查节点日志", []string{"TCP 21002"}, []string{"2200", "21001", "21003", "never-show"}},
		{"old", "sing-box" + MissingLocalTLS, []string{"UDP 22001", "Agent 未找到"}, []string{"尚未确认", "22002"}},
		{"new", "sing-box 配置校验失败，请检查节点日志", nil, []string{"22001", "证书", "私钥"}},
		{"", "sing-box 配置校验失败，请检查节点日志", nil, []string{"22001", "证书", "私钥"}},
		{"old", "sing-box 重启失败，请检查节点日志", nil, []string{"22001", "证书", "私钥"}},
	} {
		receipt := store.DeploymentReceipt{Version: tc.version, Error: tc.reason}
		draft.history = []store.DeploymentReceipt{receipt}
		state := new(API).deploymentState(draft)
		if state.History[0] != receipt || state.Status != "failed" {
			t.Fatal("changed recorded history")
		}
		for _, w := range tc.want {
			if !strings.Contains(state.Error, w) {
				t.Fatalf("missing %q in %q", w, state.Error)
			}
		}
		for _, s := range tc.exclude {
			if strings.Contains(state.Error, s) {
				t.Fatalf("unexpected %q in %q", s, state.Error)
			}
		}
	}
	draft.singbox = sb.BuildConfig([]xray.InboundSpec{{Protocol: "hysteria2", Port: 22001, Security: "tls", CertName: "site"}})
	receipt := store.DeploymentReceipt{Version: "old", Error: "sing-box 配置校验失败，请检查节点日志"}
	if draft.failureDetail(receipt) != receipt.Error {
		t.Fatal("managed certificate should not be treated as local")
	}
}

// Exercise a legacy and an upgraded receipt through the HTTP and WebSocket
// paths. No real config, credential, service process or external connection.
func TestDeploymentFailureTLSReceipt(t *testing.T) {
	c := newTestClient(t)
	c.login()
	s, err := c.app.st.CreateServer("demo", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.app.st.CreateInbound(&store.Inbound{ServerID: s.ID, Name: "demo", Port: 22001, Protocol: "hysteria2", Core: "sing-box", Enabled: true, Security: "tls", Params: `{"password":"test-secret"}`})
	if err != nil {
		t.Fatal(err)
	}
	ws := mockDeploymentAgent(t, c, s)
	for _, msg := range []string{"sing-box 配置校验失败: test-secret", "sing-box" + MissingLocalTLS} {
		done := make(chan error, 1)
		go func() {
			var apply msgOut
			ws.SetReadDeadline(time.Now().Add(5 * time.Second))
			if err := ws.ReadJSON(&apply); err != nil {
				done <- err
				return
			}
			done <- ws.WriteJSON(msgIn{Type: "result", ID: apply.ID, OK: false, Msg: msg})
		}()
		raw := c.request("POST", fmt.Sprintf("/api/servers/%d/deploy", s.ID), nil, 500).Body.String()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		state := c.request("GET", "/api/deployments", nil, 200).Body.String()
		for _, data := range []string{raw, state} {
			if !strings.Contains(data, "UDP 22001") || strings.Contains(data, "test-secret") || strings.Contains(data, "Agent 未找到") != (msg == "sing-box"+MissingLocalTLS) {
				t.Fatal("incorrect or sensitive error detail")
			}
		}
		var result struct{ Data []deploymentState }
		if json.Unmarshal([]byte(state), &result) != nil || len(result.Data) != 1 || strings.Contains(result.Data[0].History[0].Error, "22001") {
			t.Fatal("expected only the failure category in history")
		}
	}
}
