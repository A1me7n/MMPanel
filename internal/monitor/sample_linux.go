package monitor

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func readText(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimSpace(string(data))
}

func hostInfo() Sample {
	host := Sample{
		OS:     "Linux",
		Kernel: readText("/proc/sys/kernel/osrelease"),
		Arch:   runtime.GOARCH,
		Cores:  runtime.NumCPU(),
	}
	release := readText("/etc/os-release")
	if release == "" {
		release = readText("/usr/lib/os-release")
	}
	for line := range strings.SplitSeq(release, "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			host.OS = strings.Trim(v, "\"'")
			break
		}
	}
	for line := range strings.SplitSeq(readText("/proc/cpuinfo"), "\n") {
		key, value, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(key) {
		case "model name", "Processor", "Hardware", "cpu model":
			host.CPUModel = strings.TrimSpace(value)
			return host
		}
	}
	return host
}

// Bridges, bonds and VLANs report the same bytes as their lower interfaces.
func stackedNIC(name string) bool {
	dir := filepath.Join("/sys/class/net", name)
	if _, err := os.Stat(filepath.Join(dir, "tun_flags")); err == nil {
		return true
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "lower_") {
			return true
		}
	}
	return false
}

// Sample reads cumulative counters without sleeping. The first observation
// establishes the baseline, so CPU and network rates start at zero.
func (s *Sampler) Sample() (Sample, error) {
	if s.host.Arch == "" {
		s.host = hostInfo()
	}
	out := s.host
	cpu, err := parseCPU(readText("/proc/stat"))
	if err != nil {
		return Sample{}, err
	}
	if err := parseMemory(readText("/proc/meminfo"), &out); err != nil {
		return Sample{}, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs("/", &fs); err != nil {
		return Sample{}, err
	}
	out.DiskTotal = fs.Blocks * uint64(fs.Bsize)
	out.DiskUsed = delta(fs.Blocks, fs.Bfree) * uint64(fs.Bsize)
	seconds, _, _ := strings.Cut(readText("/proc/uptime"), ".")
	out.Uptime, _ = strconv.ParseUint(seconds, 10, 64)
	if load := strings.Fields(readText("/proc/loadavg")); len(load) >= 3 {
		out.Load1, _ = strconv.ParseFloat(load[0], 64)
		out.Load5, _ = strconv.ParseFloat(load[1], 64)
		out.Load15, _ = strconv.ParseFloat(load[2], 64)
	}
	parseSockets(readText("/proc/net/sockstat"), &out)
	parseSockets(readText("/proc/net/sockstat6"), &out)
	nics := parseNetwork(readText("/proc/net/dev"), stackedNIC)
	s.update(&out, time.Now(), cpu, nics)
	return out, nil
}
