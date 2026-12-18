package monitor

import "testing"

func TestLinuxHostSample(t *testing.T) {
	sampler := NewSampler()
	for range 2 {
		s, err := sampler.Sample()
		if err != nil {
			t.Fatal(err)
		}
		if s.Cores < 1 || s.CPU < 0 || s.CPU > 100 || s.OS == "" || s.Arch == "" || s.At != 0 {
			t.Fatalf("invalid host details: %+v", s)
		}
		if s.MemoryTotal == 0 || s.MemoryUsed > s.MemoryTotal || s.SwapUsed > s.SwapTotal || s.DiskTotal == 0 || s.DiskUsed > s.DiskTotal {
			t.Fatalf("invalid resource usage: %+v", s)
		}
	}
}
