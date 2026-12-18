package monitor

import (
	"testing"
	"time"
)

func TestCPUTicks(t *testing.T) {
	cpu, err := parseCPU("cpu  20 10 5 50 10 2 2 1 15 8\ncpu0 0 0 0 0")
	if err != nil || cpu.total != 100 || cpu.idle != 60 {
		t.Fatalf("CPU counters include guest time or missed iowait: %+v (%v)", cpu, err)
	}
	for _, line := range []string{"", "cpu0 1 2 3 4", "cpu 1 2 ? 4"} {
		if _, err := parseCPU(line); err == nil {
			t.Errorf("accepted malformed aggregate %q", line)
		}
	}
}

func TestSamplerDeltas(t *testing.T) {
	s := NewSampler()
	start := time.Unix(1, 0)
	var first, second, third Sample
	s.update(&first, start, cpuTicks{500, 100}, map[string]nicBytes{
		"eth0": {100, 200}, "eth1": {200, 300},
	})
	if first.CPU != 0 || first.RxRate != 0 || first.TxRate != 0 || first.RxBytes != 300 || first.TxBytes != 500 {
		t.Fatalf("unexpected first sample: %+v", first)
	}
	// One NIC disappears and another replaces it. Its lifetime bytes must
	// not contribute to the current interval's rates.
	s.update(&second, start.Add(2500*time.Millisecond), cpuTicks{600, 175}, map[string]nicBytes{
		"eth0": {350, 700}, "eth2": {9999, 9999},
	})
	if second.CPU != 25 || second.RxRate != 100 || second.TxRate != 200 {
		t.Fatalf("wrong rates or CPU utilization: %+v", second)
	}
	s.update(&third, start.Add(5*time.Second), cpuTicks{5, 2}, map[string]nicBytes{"eth0": {1, 1}})
	if third.CPU != 0 || third.RxRate != 0 || third.TxRate != 0 {
		t.Fatalf("counter reset caused a spike: %+v", third)
	}
}

func TestMemoryAccounting(t *testing.T) {
	var sample Sample
	data := "MemTotal: 100 kB\nMemFree: 10 kB\nMemAvailable: 40 kB\nSwapTotal: 80 kB\nSwapFree: 50 kB"
	if err := parseMemory(data, &sample); err != nil {
		t.Fatal(err)
	}
	if sample.MemoryTotal != 100*1024 || sample.MemoryUsed != 60*1024 || sample.SwapTotal != 80*1024 || sample.SwapUsed != 30*1024 {
		t.Fatalf("unexpected byte counts: %+v", sample)
	}
	data = "MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 30 kB\nSReclaimable: 3 kB\nShmem: 1 kB"
	if err := parseMemory(data, &sample); err != nil || sample.MemoryUsed != 53*1024 || sample.SwapUsed != 0 {
		t.Fatalf("legacy memory fallback: %+v (%v)", sample, err)
	}
	if err := parseMemory("MemTotal: bad kB", &sample); err == nil {
		t.Fatal("missing MemTotal should reject sample")
	}
}

func TestNetworkAccounting(t *testing.T) {
	var data string
	for _, name := range []string{"eth0", "ens3", "lo", "docker0", "vethabc", "br-123", "wg0", "tun0", "bond0"} {
		data += " " + name + ": 100 2 3 4 5 6 7 8 900 10 11 12 13 14 15 16\n"
	}
	nics := parseNetwork(data, func(name string) bool { return name == "bond0" })
	if len(nics) != 2 || nics["eth0"].rx != 100 || nics["ens3"].tx != 900 {
		t.Fatalf("unexpected devices or byte counts: %+v", nics)
	}
	var sample Sample
	parseSockets("TCP: inuse 4 orphan 2 tw 10\nUDP: inuse 5 mem 0\nRAW: inuse 1", &sample)
	parseSockets("TCP6: inuse 2\nUDP6: inuse 3\nUDPLITE6: inuse 5", &sample)
	if sample.TCP != 6 || sample.UDP != 8 {
		t.Fatalf("wrong IPv4/IPv6 totals: TCP=%d UDP=%d", sample.TCP, sample.UDP)
	}
}
