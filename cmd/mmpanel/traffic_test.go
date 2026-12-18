package main

import "testing"

func TestWGDelta(t *testing.T) {
	previous := [2]int64{105, 523}
	for _, tc := range []struct{ now, want [2]int64 }{
		{previous, [2]int64{}},
		{[2]int64{106, 600}, [2]int64{1, 77}},
		{[2]int64{1, 700}, [2]int64{1, 177}},
	} {
		if got := wgDelta(previous, tc.now); got != tc.want {
			t.Fatalf("delta=%v, want %v", got, tc.want)
		}
	}
}
