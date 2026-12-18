package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"

	"mmpanel/internal/api"
)

// These fixtures avoid changing or interrogating the machine running the tests.
func socketRow(addr string, port int, state string) string {
	b := netip.MustParseAddr(addr).AsSlice()
	var host strings.Builder
	for len(b) > 0 {
		fmt.Fprintf(&host, "%08X", binary.NativeEndian.Uint32(b))
		b = b[4:]
	}
	return fmt.Sprintf("  0: %s:%04X 00000000:0000 %s ...\n", host.String(), port, state)
}

const socketHeader = "sl local_address rem_address st\n"

const ufwStatus = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp (OpenSSH)           ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere    # secret-test
443/udp                    DENY IN     Anywhere
8443/tcp                   ALLOW IN    192.0.2.33
9000:9010/udp              ALLOW IN    Anywhere
53/udp                     ALLOW OUT   Anywhere
443/tcp (v6)               DENY IN     Anywhere (v6)
`

func TestDiagnosticSocketTypesAndPrivacy(t *testing.T) {
	proc := fstest.MapFS{
		"tcp": &fstest.MapFile{Data: []byte(socketHeader +
			socketRow("192.0.2.33", 443, "0A") +
			socketRow("127.0.0.7", 8443, "0A") +
			socketRow("0.0.0.0", 9000, "01"))},
		"tcp6": &fstest.MapFile{Data: []byte(socketHeader +
			socketRow("::", 24321, "0A") +
			socketRow("::1", 444, "0A") +
			socketRow("::ffff:127.0.0.1", 445, "0A"))},
		"udp": &fstest.MapFile{Data: []byte(socketHeader +
			socketRow("0.0.0.0", 443, "07") +
			socketRow("0.0.0.0", 53, "01"))},
	}
	ports := []api.DiagnosticPort{
		{Network: "tcp", Port: 443}, {Network: "udp", Port: 443},
		{Network: "tcp", Port: 8443}, {Network: "tcp", Port: 9000},
		{Network: "tcp", Port: 24321}, {Network: "tcp", Port: 444},
		{Network: "tcp", Port: 445}, {Network: "udp", Port: 53},
		{Network: "tcp", Port: 443}, {Network: "invalid", Port: 22},
		{Network: "tcp", Port: 0}, {Network: "udp", Port: 65536},
	}
	n := 0
	read := func() firewallSnapshot {
		n++
		return parseUFW(ufwStatus)
	}
	got := inspectListeners(ports, proc, read)
	if len(got) != 8 || n != 1 {
		t.Fatalf("checked %d listeners using %d firewall snapshots", len(got), n)
	}
	for i, want := range []struct{ listen, firewall, detail string }{
		{"pass", "pass", "IPv4"}, {"pass", "fail", "IPv4"},
		{"fail", "unknown", "回环"}, {"fail", "warn", "未检测"},
		{"pass", "warn", "通配"}, {"fail", "warn", "回环"},
		{"fail", "warn", "回环"}, {"fail", "warn", "未检测"},
	} {
		c := got[i]
		if c.Port != ports[i].Port || c.Network != ports[i].Network || c.Listening != want.listen || c.Firewall != want.firewall || !strings.Contains(c.ListenDetail, want.detail) || c.FirewallDetail == "" {
			t.Errorf("check %d = %+v", i, c)
		}
	}
	out, _ := json.Marshal(got)
	for _, secret := range []string{"secret-test", "192.0.2.33", "OpenSSH", "ALLOW IN", "127.0.0.7"} {
		if strings.Contains(string(out), secret) {
			t.Fatal("diagnostics leaked raw rules or addresses")
		}
	}
	// A second request must observe a changed port rather than stale sockets.
	proc["tcp"].Data = []byte(socketHeader + socketRow("0.0.0.0", 8443, "0A"))
	got = inspectListeners(ports, proc, read)
	if got[0].Listening != "fail" || got[2].Listening != "pass" || n != 2 {
		t.Fatal("socket snapshot did not refresh")
	}
}

func TestDiagnosticLimitsAndIncompleteData(t *testing.T) {
	var ports []api.DiagnosticPort
	for i := 1; i <= 80; i++ {
		ports = append(ports, api.DiagnosticPort{Port: i, Network: "tcp"})
	}
	if got := inspectListeners(ports, nil, nil); len(got) != 64 || got[0].Listening != "unknown" || got[0].Firewall != "unknown" {
		t.Fatal("failed to limit listeners or handle unsupported platform")
	}
	for _, content := range []string{"", socketHeader + "bad row\n", socketHeader + "0: ZZZZZZZZ:0001 ... 0A\n"} {
		proc := fstest.MapFS{"tcp": &fstest.MapFile{Data: []byte(content)}}
		if got := inspectListeners(ports[:1], proc, func() firewallSnapshot { return firewallSnapshot{} }); got[0].Listening != "unknown" {
			t.Fatal("incomplete socket table treated as conclusive")
		}
	}
	if got := inspectListeners(nil, fstest.MapFS{}, nil); len(got) != 0 {
		t.Fatal("empty request should skip inspection")
	}
	if _, err := new(firewallOutput).Write(make([]byte, 512<<10+1)); err == nil {
		t.Fatal("oversized firewall output accepted")
	}
}

func TestDiagnosticFirewallUFW(t *testing.T) {
	fw := loadFirewall(func(name string, args ...string) string {
		if name != "ufw" || strings.Join(args, " ") != "status verbose" {
			t.Fatal("expected only a read-only UFW status check")
		}
		return ufwStatus
	})
	for _, tt := range []struct {
		port, family   int
		protocol, want string
	}{
		{443, family4, "tcp", "pass"}, {443, family6, "tcp", "fail"},
		{443, bothFamilies, "tcp", "warn"}, {8443, family4, "tcp", "unknown"},
		{9005, family4, "udp", "pass"}, {9005, family4, "tcp", "warn"},
		{53, family4, "udp", "warn"}, {24321, family4, "tcp", "warn"},
	} {
		if got, _ := fw.describe(api.DiagnosticPort{Port: tt.port, Network: tt.protocol}, tt.family); got != tt.want {
			t.Errorf("UFW %+v got %s", tt, got)
		}
	}
}

func TestDiagnosticFirewallFallbackAndRuleOrder(t *testing.T) {
	const rules = `-P INPUT DROP
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 8443 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp -m multiport --dports 443,8443 -j ACCEPT
-A INPUT -s 192.0.2.33/32 -p tcp -m tcp --dport 9443 -j ACCEPT
`
	const nft = `{"nftables":[
		{"chain":{"family":"ip6","table":"filter","name":"incoming","hook":"input","policy":"drop"}},
		{"rule":{"family":"ip6","table":"filter","chain":"incoming","expr":[
			{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":443}},
			{"counter":{"bytes":32}},{"accept":null}]}},
		{"rule":{"family":"ip6","table":"filter","chain":"incoming","expr":[
			{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
			{"jump":{"target":"custom"}}]}}
	]}`
	commands := map[string]string{
		"ufw status verbose":     "Status: inactive\n",
		"iptables -S INPUT":      rules,
		"ip6tables -S INPUT":     "",
		"nft -n -j list ruleset": nft,
	}
	fw := loadFirewall(func(name string, args ...string) string {
		key := name + " " + strings.Join(args, " ")
		out, ok := commands[key]
		if !ok {
			t.Fatalf("unexpected command %s", key)
		}
		delete(commands, key)
		return out
	})
	if len(commands) != 0 {
		t.Fatal("missing fallback checks")
	}
	for _, tt := range []struct {
		port, family   int
		protocol, want string
	}{
		{443, family4, "tcp", "pass"}, {443, family4, "udp", "fail"},
		{8443, family4, "tcp", "fail"}, {9443, family4, "tcp", "unknown"},
		{443, family6, "tcp", "unknown"}, {443, family6, "udp", "pass"},
		{8443, family6, "udp", "fail"},
	} {
		if got, _ := fw.describe(api.DiagnosticPort{Port: tt.port, Network: tt.protocol}, tt.family); got != tt.want {
			t.Errorf("fallback %+v got %s", tt, got)
		}
	}
	p := api.DiagnosticPort{Port: 443, Network: "tcp"}
	for _, s := range []string{"-A INPUT ! -p tcp -j DROP", "-A INPUT -j custom", "-A INPUT -i eth0 -j ACCEPT"} {
		if parseIPTables("-P INPUT ACCEPT\n"+s).check(p) != "unknown" {
			t.Fatalf("ambiguous rule treated as conclusive: %s", s)
		}
	}
	fw[family4] = append(fw[family4], firewallPolicy{source: "nft", fallback: "fail"})
	if got, _ := fw.describe(p, family4); got != "unknown" {
		t.Fatal("conflicting policies treated as conclusive")
	}
}
