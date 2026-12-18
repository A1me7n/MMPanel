package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestDailyTrafficScopesAndWindow(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB().Close()

	now := time.Now()
	date := func(offset int) string { return now.AddDate(0, 0, offset).Format(time.DateOnly) }
	// Only two calendar dates fall within the interval, even if a restored
	// database also contains tomorrow's figures.
	for _, offset := range []int{-7, -6, 0, 1} {
		if err := st.AddDailyTraffic(date(offset), 1, "alpha", "", 100, 200); err != nil {
			t.Fatal(err)
		}
		if err := st.AddDailyTraffic(date(offset), 1, "", "bob", 1, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddDailyTraffic(date(0), 2, "beta", "", 7, 9); err != nil {
		t.Fatal(err)
	}

	totals, err := st.DailyTotals(7)
	want := []DailyTotal{{date(-6), 100, 200}, {date(0), 107, 209}}
	if err != nil || !slices.Equal(totals, want) {
		t.Fatalf("daily totals = %+v, want %+v, err = %v", totals, want, err)
	}
	users, err := st.TrafficByUser(7, 10)
	if err != nil || !slices.Equal(users, []TrafficRank{{"bob", 2, 4}}) {
		t.Fatalf("user totals = %+v, err = %v", users, err)
	}
	inbounds, err := st.TrafficByInbound(7, 10)
	if err != nil || !slices.Equal(inbounds, []TrafficRank{{"alpha", 200, 400}, {"beta", 7, 9}}) {
		t.Fatalf("inbound totals = %+v, err = %v", inbounds, err)
	}
}
