package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/api"
)

// No real journal, service or executable is touched.
func TestVPSServiceBoundaries(t *testing.T) {
	m, _ := fakeVPS()
	m.locked = "disabled" // independent from UFW
	calls := 0
	unit := "xray.service"
	action := "restart"
	m.operations = &serviceOperations{run: func(_ time.Duration, path string, args ...string) (string, bool) {
		calls++
		if path == "/usr/bin/journalctl" {
			if strings.Join(args, " ") != "--no-pager --quiet --output=json --output-fields=PRIORITY,MESSAGE --lines=40 --unit="+unit {
				t.Fatal("unexpected journal arguments")
			}
			return `{"__REALTIME_TIMESTAMP":"1700000000123456","PRIORITY":"3","MESSAGE":"bind: address already in use at 10.1.1.1 token=never-send"}
{"__REALTIME_TIMESTAMP":"1700000001123456","PRIORITY":"6","MESSAGE":"secret-configuration"}
{"__REALTIME_TIMESTAMP":"1700000002123456","MESSAGE":[38,89,90]}`, true
		}
		if path != "/usr/bin/systemctl" || strings.Join(args, " ") != "--no-ask-password "+action+" -- "+unit {
			t.Fatal("unexpected service arguments")
		}
		return "", true
	}}
	r := api.VPSRequest{Mode: "service", Service: "xray", Action: "restart"}
	if m.handle(&r).Error == "" {
		t.Fatal("unprivileged service operation")
	}
	m.operations.control = true
	m.locked = "transport"
	if m.handle(&r).Error == "" {
		t.Fatal("insecure agent")
	}
	m.locked = "disabled"
	for _, bad := range []api.VPSRequest{
		{Mode: "service", Action: "restart", Service: "sshd"},
		{Mode: "service", Action: "restart", Service: "xray.service"},
		{Mode: "service", Action: "enable", Service: "xray"},
		{Mode: "service", Action: "logs", Service: "*"},
		{Mode: "service", Action: "stop", Service: "sing-box", Address: "host"},
	} {
		if m.handle(&bad).Error == "" {
			t.Fatal("accepted out-of-scope command")
		}
	}
	if calls != 0 || newServiceOperations("other", "sing-box", false) != nil {
		t.Fatal("unsafe local service")
	}
	m.pending = &ufwPlan{}
	if m.handle(&r).Xray != "active" || m.pending != nil || calls != 1 {
		t.Fatal("verified service state or firewall invalidation missing")
	}
	action, unit = "stop", "sing-box.service"
	r.Action, r.Service = "stop", "sing-box"
	if m.handle(&r).Error != "service" {
		t.Fatal("false positive on failed stop")
	}
	m.service = func(sb bool) vpsService {
		if !sb {
			t.Fatal("wrong unit")
		}
		return vpsService{state: "inactive"}
	}
	if m.handle(&r).SingBox != "inactive" {
		t.Fatal("stop not verified")
	}
	m.operations.control = false
	r.Action = "logs"
	result := m.handle(&r)
	if result.Error != "" || len(result.Logs) != 3 || result.Logs[0].Event != "bind" || result.Logs[1].Event != "other" || result.Logs[0].Priority != 3 {
		t.Fatal("classification failed")
	}
	encoded, _ := json.Marshal(result)
	for _, secret := range []string{"token", "never-send", "10.1.1.1", "secret-configuration"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("raw journal data was disclosed")
		}
	}
	if _, ok := classifyJournal(strings.Repeat("{\"__REALTIME_TIMESTAMP\":\"1700000000000000\"}\n", 41)); ok {
		t.Fatal("accepted too many journal entries")
	}
}
