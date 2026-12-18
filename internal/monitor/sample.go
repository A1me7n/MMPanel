// Package monitor collects host metrics for the MMPanel agent.
package monitor

import "time"

// Sample reports sizes in bytes, transfer rates in bytes/s and uptime in seconds.
// The controller supplies At and RTT. Older samples and agents omit RTT.
type Sample struct {
	At          int64    `json:"at"`
	RTT         *float64 `json:"rtt_ms,omitempty"`
	CPU         float64  `json:"cpu"`
	Cores       int      `json:"cores"`
	CPUModel    string   `json:"cpu_model"`
	MemoryUsed  uint64   `json:"memory_used"`
	MemoryTotal uint64   `json:"memory_total"`
	SwapUsed    uint64   `json:"swap_used"`
	SwapTotal   uint64   `json:"swap_total"`
	DiskUsed    uint64   `json:"disk_used"`
	DiskTotal   uint64   `json:"disk_total"`
	RxBytes     uint64   `json:"rx_bytes"`
	TxBytes     uint64   `json:"tx_bytes"`
	RxRate      uint64   `json:"rx_rate"`
	TxRate      uint64   `json:"tx_rate"`
	Uptime      uint64   `json:"uptime"`
	OS          string   `json:"os"`
	Kernel      string   `json:"kernel"`
	Arch        string   `json:"arch"`
	Load1       float64  `json:"load1"`
	Load5       float64  `json:"load5"`
	Load15      float64  `json:"load15"`
	TCP         int      `json:"tcp"`
	UDP         int      `json:"udp"`
}

type cpuTicks struct{ total, idle uint64 }
type nicBytes struct{ rx, tx uint64 }

// Sampler retains one observation for deltas. Call Sample serially.
type Sampler struct {
	host Sample
	last time.Time
	cpu  cpuTicks
	nics map[string]nicBytes
}

func NewSampler() *Sampler { return &Sampler{} }

func delta(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}
	return current - previous
}

// Start each new interface at zero rate and handle counter resets separately.
func (s *Sampler) update(sample *Sample, now time.Time, cpu cpuTicks, nics map[string]nicBytes) {
	var rx, tx uint64
	for name, counters := range nics {
		sample.RxBytes += counters.rx
		sample.TxBytes += counters.tx
		if prev, ok := s.nics[name]; ok {
			rx += delta(counters.rx, prev.rx)
			tx += delta(counters.tx, prev.tx)
		}
	}
	if elapsed := now.Sub(s.last).Seconds(); !s.last.IsZero() && elapsed > 0 {
		sample.RxRate = uint64(float64(rx) / elapsed)
		sample.TxRate = uint64(float64(tx) / elapsed)
		total := delta(cpu.total, s.cpu.total)
		idle := delta(cpu.idle, s.cpu.idle)
		if total > 0 && cpu.idle >= s.cpu.idle {
			sample.CPU = 100 * float64(delta(total, idle)) / float64(total)
		}
	}
	s.last, s.cpu, s.nics = now, cpu, nics
}
