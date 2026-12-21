package main

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"mmpanel/internal/api"
)

type serviceOperations struct {
	control bool
	openRC  bool
	run     func(time.Duration, string, ...string) (string, bool)
}

func newServiceOperations(xray, singbox string, openRC bool) *serviceOperations {
	// Custom local unit names are fine for inspection, never for web actions.
	if strings.TrimSuffix(xray, ".service") != "xray" || strings.TrimSuffix(singbox, ".service") != "sing-box" {
		return nil
	}
	return &serviceOperations{control: os.Geteuid() == 0, openRC: openRC, run: runVPS}
}

func (m *vpsManager) handleService(req *api.VPSRequest) api.VPSReport {
	ops := m.operations
	denied := api.VPSReport{Error: "unsupported"}
	if ops == nil || !req.ValidService() {
		return denied
	}
	unit := req.Service + ".service"
	if req.Action == "logs" {
		if ops.openRC {
			return denied
		}
		raw, ok := ops.run(4*time.Second, "/usr/bin/journalctl", "--no-pager", "--quiet", "--output=json", "--output-fields=PRIORITY,MESSAGE", "--lines=40", "--unit="+unit)
		if !ok {
			return api.VPSReport{Error: "journal"}
		}
		logs, ok := classifyJournal(raw)
		if !ok {
			return api.VPSReport{Error: "journal"}
		}
		return api.VPSReport{Logs: logs}
	}
	if !ops.control {
		return denied
	}
	m.pending = nil
	path, args := "/usr/bin/systemctl", []string{"--no-ask-password", req.Action, "--", unit}
	if ops.openRC {
		path, args = rcService, []string{req.Service, req.Action}
	}
	if _, ok := ops.run(9*time.Second, path, args...); !ok {
		return api.VPSReport{Error: "service"}
	}
	isSB := req.Service == "sing-box"
	state := m.service(isSB).state
	if (req.Action == "stop" && state != "inactive") || (req.Action != "stop" && state != "active") {
		return api.VPSReport{Error: "service"}
	}
	if isSB {
		return api.VPSReport{SingBox: state}
	}
	return api.VPSReport{Xray: state}
}

// journalctl embeds message text, paths, credentials and client addresses.
// Map it locally into a small vocabulary, including a safe fallback for
// binary or unrecognized messages. No raw message or identifier crosses WS.
func classifyJournal(raw string) ([]api.VPSLog, bool) {
	logs := []api.VPSLog{}
	for line := range strings.Lines(raw) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry struct {
			Time     string          `json:"__REALTIME_TIMESTAMP"`
			Priority string          `json:"PRIORITY"`
			Message  json.RawMessage `json:"MESSAGE"`
		}
		if len(logs) >= 40 || json.Unmarshal([]byte(line), &entry) != nil {
			return nil, false
		}
		micros, err := strconv.ParseInt(entry.Time, 10, 64)
		if err != nil || micros < 1_000_000 {
			return nil, false
		}
		priority, err := strconv.Atoi(entry.Priority)
		if err != nil || priority < 0 || priority > 7 {
			priority = 6
		}
		var message string
		_ = json.Unmarshal(entry.Message, &message)
		logs = append(logs, api.VPSLog{At: micros / 1_000_000, Priority: priority, Event: journalEvent(message)})
	}
	return logs, true
}

func journalEvent(message string) string {
	s := strings.ToLower(message)
	for _, p := range []struct{ word, kind string }{
		{"address already in use", "bind"}, {"permission denied", "permission"},
		{"failed to load config", "config"}, {"invalid config", "config"}, {"parse config", "config"},
		{"failed to read config", "config"}, {"decode config", "config"},
		{"failed to load certificate", "certificate"}, {"x509:", "certificate"}, {"private key", "certificate"},
		{"connection refused", "refused"}, {"no such host", "dns"}, {"timeout", "timeout"},
		{"timed out", "timeout"}, {"scheduled restart", "restart"}, {"process exited", "exit"},
		{"failed", "failed"}, {"stopping ", "stopping"}, {"stopped ", "stopped"},
		{"starting ", "starting"}, {"started ", "started"}, {"accepted ", "accepted"}, {"rejected ", "rejected"},
	} {
		if strings.Contains(s, p.word) {
			return p.kind
		}
	}
	return "other"
}
