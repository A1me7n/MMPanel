package monitor

import (
	"errors"
	"strconv"
	"strings"
)

func parseCPU(data string) (cpuTicks, error) {
	line, _, _ := strings.Cut(data, "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuTicks{}, errors.New("missing CPU counters in /proc/stat")
	}
	var cpu cpuTicks
	// Guest time is already included in user and nice. Treat iowait as idle.
	for i := 1; i < len(fields) && i <= 8; i++ {
		ticks, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return cpuTicks{}, err
		}
		cpu.total += ticks
		if i == 4 || i == 5 {
			cpu.idle += ticks
		}
	}
	return cpu, nil
}

func parseMemory(data string, sample *Sample) error {
	mem := make(map[string]uint64)
	for line := range strings.SplitSeq(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[2] == "kB" {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				mem[strings.TrimSuffix(fields[0], ":")] = kb * 1024
			}
		}
	}
	if mem["MemTotal"] == 0 {
		return errors.New("missing MemTotal in /proc/meminfo")
	}
	available, ok := mem["MemAvailable"]
	if !ok {
		available = mem["MemFree"] + mem["Buffers"] + mem["Cached"] + mem["SReclaimable"]
		available = delta(available, mem["Shmem"])
	}
	sample.MemoryTotal = mem["MemTotal"]
	sample.MemoryUsed = delta(sample.MemoryTotal, available)
	sample.SwapTotal = mem["SwapTotal"]
	sample.SwapUsed = delta(sample.SwapTotal, mem["SwapFree"])
	return nil
}

func parseNetwork(data string, stacked func(string) bool) map[string]nicBytes {
	counters := make(map[string]nicBytes)
	for line := range strings.SplitSeq(data, "\n") {
		name, stats, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || name == "lo" {
			continue
		}
		fields := strings.Fields(stats)
		if len(fields) < 9 || virtualNIC(name) || stacked(name) {
			continue
		}
		rx, rxErr := strconv.ParseUint(fields[0], 10, 64)
		tx, txErr := strconv.ParseUint(fields[8], 10, 64)
		if rxErr == nil && txErr == nil {
			counters[name] = nicBytes{rx, tx}
		}
	}
	return counters
}

// Keep guest interfaces like eth0, ens3 and venet0 even when the hypervisor
// presents them as virtual devices. Skip host-side container links and tunnels.
func virtualNIC(name string) bool {
	for _, prefix := range []string{
		"veth", "docker", "br-", "virbr", "ifb", "cni", "flannel", "cali", "kube-",
		"tun", "tap", "ip6tnl", "gre", "sit", "vxlan", "wg", "tailscale", "zt",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// /proc/net/sockstat{,6} provides per-protocol socket counts without walking
// all the connection tables on a busy server.
func parseSockets(data string, sample *Sample) {
	for line := range strings.SplitSeq(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "inuse" {
			continue
		}
		n, err := strconv.Atoi(fields[2])
		if err != nil || n < 0 {
			continue
		}
		switch fields[0] {
		case "TCP:", "TCP6:":
			sample.TCP += n
		case "UDP:", "UDP6:":
			sample.UDP += n
		}
	}
}
