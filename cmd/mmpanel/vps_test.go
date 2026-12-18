package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/api"
	"net/netip"
)

const mockIP = "192.0.2.10"

func fakeVPS() (*vpsManager, api.VPSRequest) {
	n := api.VPSNode{ID: 1, Name: "test", Protocol: "vless", DiagnosticPort: api.DiagnosticPort{Port: 24321, Network: "tcp"}}
	m := &vpsManager{
		token:     "test-only",
		addresses: func() []string { return []string{mockIP} },
		service:   func(bool) vpsService { return vpsService{state: "active"} },
		listeners: func([]api.DiagnosticPort) []api.ListenerCheck { return []api.ListenerCheck{{Listening: "pass"}} },
		owns:      func(vpsService, api.VPSNode, string) bool { return true },
	}
	return m, api.VPSRequest{Mode: "preview", Nodes: []api.VPSNode{n}, Action: "allow", Address: mockIP}
}

// All lookups and commands in these tests are pure fixtures. No actual
// service, network interface, firewall or system config is accessed.
func TestVPSFirewallPreviewAndWithdraw(t *testing.T) {
	m, q := fakeVPS()
	marker := m.marker(mockIP, q.Nodes[0].DiagnosticPort)
	line := mockIP + " 24321/tcp ALLOW IN Anywhere # " + marker + "\n"
	state := ufwStatus
	changes := 0
	m.run = func(args ...string) string {
		switch strings.Join(args, " ") {
		case "status verbose":
			return state
		case "allow in proto tcp from any to " + mockIP + " port 24321 comment " + marker:
			state += line
			changes++
		case "delete allow in proto tcp from any to " + mockIP + " port 24321":
			if !strings.Contains(state, line) {
				t.Error("missing ownership marker")
			}
			state = strings.Replace(state, line, "", 1)
			changes++
		default:
			t.Fatalf("unexpected invocation %q", args)
		}
		return "ok"
	}
	inspect := api.VPSRequest{Mode: "inspect", Nodes: q.Nodes}
	for i, action := range []string{"allow", "revoke"} {
		status := m.handle(&inspect)
		if status.Address != mockIP || status.UFW != "active" || len(status.Rules) != 1 || status.Rules[0].Action != action {
			t.Fatalf("unexpected status %+v", status)
		}
		q.Action = action
		preview := m.handle(&q)
		if preview.Error != "" || preview.Nonce == "" || changes != i {
			t.Fatalf("unexpected preview %+v", preview)
		}
		apply := api.VPSRequest{Mode: "apply", Nonce: preview.Nonce}
		if msg := m.handle(&apply).Error; msg != "" || changes != i+1 {
			t.Fatalf("apply %d: %s", i, msg)
		}
		if msg := m.handle(&apply).Error; msg != "stale" || changes != i+1 {
			t.Fatal("replay accepted")
		}
	}
	if state != ufwStatus {
		t.Fatal("prior rules not preserved")
	}
}

func TestVPSFirewallRejectsUnsafeRequests(t *testing.T) {
	m, q := fakeVPS()
	state := ufwStatus
	m.run = func(args ...string) string {
		if strings.Join(args, " ") != "status verbose" {
			t.Fatalf("mutation reached: %q", args)
		}
		return state
	}
	expectBlocked := func(req api.VPSRequest) {
		t.Helper()
		if r := m.handle(&req); r.Error == "" || r.Nonce != "" {
			t.Fatalf("accepted %+v", req)
		}
	}
	for _, action := range []string{"", "disable", "delete", "allow all", "revoke"} {
		r := q
		r.Action = action
		expectBlocked(r)
	}
	for _, addr := range []string{"", "0.0.0.0", "::", "::1", "192.0.2.11", "192.0.2.10/32", "127.0.0.1"} {
		r := q
		r.Address = addr
		expectBlocked(r)
	}
	for _, port := range []int{-1, 0, 22, 80, 2222, 9090, 12889, 65536} {
		r := q
		r.Nodes = []api.VPSNode{q.Nodes[0]}
		r.Nodes[0].Port = port
		expectBlocked(r)
	}
	m.locked = "disabled"
	expectBlocked(q)
	if r := m.handle(&api.VPSRequest{Mode: "inspect", Nodes: q.Nodes}); r.Error != "" || r.Rules[0].Action != "" {
		t.Fatal("read only mode")
	}
	m.locked = ""
	for _, rule := range []string{
		"24321/tcp ALLOW IN Anywhere",
		mockIP + " 24321/tcp ALLOW IN Anywhere # old-comment",
		"24321/tcp DENY IN Anywhere",
		"24320:24322/tcp ALLOW IN 192.0.2.55",
		"Anywhere on eth0 ALLOW IN 192.0.2.1",
	} {
		state = ufwStatus + rule + "\n"
		expectBlocked(q)
		r := q
		r.Action = "revoke"
		expectBlocked(r)
	}
	state = "Status: inactive\n"
	expectBlocked(q)
	state = ufwStatus
	m.owns = func(vpsService, api.VPSNode, string) bool { return false }
	expectBlocked(q)
}

func TestVPSFirewallChangeInvalidatesPlan(t *testing.T) {
	m, q := fakeVPS()
	state := ufwStatus
	m.run = func(args ...string) string {
		if strings.Join(args, " ") != "status verbose" {
			t.Fatalf("mutation reached: %q", args)
		}
		return state
	}
	for _, event := range []string{"fingerprint", "expired", "nonce", "listener"} {
		result := m.handle(&q)
		if result.Error != "" {
			t.Fatal(result.Error)
		}
		confirm := api.VPSRequest{Mode: "apply", Nonce: result.Nonce}
		switch event {
		case "fingerprint":
			state += "23456/tcp ALLOW IN Anywhere\n"
		case "expired":
			m.pending.expires = time.Now().Add(-time.Second)
		case "nonce":
			confirm.Nonce = "not-issued"
		case "listener":
			m.owns = func(vpsService, api.VPSNode, string) bool { return false }
		}
		if r := m.handle(&confirm); r.Error == "" || m.pending != nil {
			t.Fatalf("%s did not invalidate plan", event)
		}
	}
}

func TestVPSScopedDestinationAndListener(t *testing.T) {
	n := api.DiagnosticPort{Port: 24321, Network: "tcp"}
	raw := ufwStatus + mockIP + " 24321/tcp ALLOW IN Anywhere\n"
	for address, want := range map[string]string{"": "unknown", mockIP: "pass", "192.0.2.20": "warn"} {
		fw := parseUFWFor(raw, address)
		if got, _ := fw.describe(n, family4); got != want {
			t.Errorf("%s: got %s, wanted %s", address, got, want)
		}
		if got, _ := fw.describe(api.DiagnosticPort{Port: 24567, Network: "tcp"}, family4); got != "warn" {
			t.Error("unrelated scoped rule affected port")
		}
	}
	owner := socketOwnership{target: netip.MustParseAddr(mockIP), owned: map[string]bool{"socket:[42]": true}}
	row := func(addr string, inode int) {
		fields := make([]string, 10)
		fields[9] = fmt.Sprint(inode)
		owner.observe(netip.MustParseAddr(addr), fields)
	}
	row("192.0.2.20", 43)
	if owner.matched || owner.foreign {
		t.Error("unrelated socket matched")
	}
	row("::", 42)
	if !owner.matched || owner.foreign {
		t.Error("missing IPv6 wildcard match")
	}
	row("0.0.0.0", 43)
	if !owner.foreign {
		t.Error("missed conflicting owner")
	}
	_, q := fakeVPS()
	if !configuredListener(strings.NewReader(`{"inbounds":[{"tag":"in-test","port":24321,"protocol":"vless"}]}`), q.Nodes[0]) {
		t.Error("missing Xray match")
	}
	if configuredListener(strings.NewReader(`{"inbounds":[{"tag":"in-stale","port":24321,"protocol":"vless"}]}`), q.Nodes[0]) {
		t.Error("wrong tag matched")
	}
	q.Nodes[0].Network = "udp"
	q.Nodes[0].Protocol = "hysteria2"
	if !q.Nodes[0].Manageable() || !configuredListener(strings.NewReader(`{"inbounds":[{"tag":"in-test","listen_port":24321,"type":"hysteria2"}]}`), q.Nodes[0]) {
		t.Error("missing sing-box UDP match")
	}
	for endpoint, want := range map[string]bool{"ws://localhost": false, "ws://127.0.0.1:8080": true, "ws://example.test:80": false, "wss://example.test": true, "http://127.0.0.1": false} {
		if vpsSecure(endpoint) != want {
			t.Errorf("transport %s", endpoint)
		}
	}
}
