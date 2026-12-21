package update

import (
	"strconv"
	"strings"
)

const (
	agentBase = "/usr/local/bin/mmpanel-agent"
	agentUnit = "/etc/systemd/system/mmpanel-agent.service"
)

// Only trust the service manager's effective configuration. Reading the unit
// file alone misses drop-ins and edits waiting for daemon-reload.
func agentServiceReady(output string, pid int) bool {
	if pid <= 1 || len(output) > 32768 {
		return false
	}
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, dup := props[k]; !ok || dup {
			return false
		}
		props[k] = v
	}
	return props["Restart"] == "always" && props["MainPID"] == strconv.Itoa(pid) &&
		props["NeedDaemonReload"] == "no" && props["ActiveState"] == "active" &&
		props["SubState"] == "running" && props["Type"] == "simple" &&
		props["RestartPreventExitStatus"] == "" && props["FragmentPath"] == agentUnit &&
		strings.HasPrefix(props["ExecStart"], "{ path="+agentBase+" ; argv[]="+agentBase+" agent --master https://")
}
