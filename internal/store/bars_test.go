package store

import (
	"testing"
	"time"
)

// Bars split a window into equal buckets; an empty bucket is a zero bar, a
// bucket where one of two probes failed is one up of two.
func TestCheckBarsBuckets(t *testing.T) {
	s, ctx := open(t), t.Context()
	to := time.Now().Truncate(time.Hour)
	from := to.Add(-4 * time.Hour)
	var samples []Sample
	for _, h := range []int{0, 1, 3} {
		at := from.Add(time.Duration(h)*time.Hour + 10*time.Minute)
		samples = append(samples,
			Sample{Check: "a", Probe: "ru", At: at, Up: h != 1},
			Sample{Check: "a", Probe: "de", At: at, Up: true},
			Sample{Check: "sub/x", Probe: "de", At: at, Up: true})
	}
	if err := s.WriteSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	if err := s.Rollup(ctx, time.Now()); err != nil { // hour-long bars count rollups
		t.Fatal(err)
	}
	bars, err := s.CheckBars(ctx, from, to, 4)
	if err != nil {
		t.Fatal(err)
	}
	a := bars["a"]
	if len(a) != 4 {
		t.Fatalf("buckets: %+v", a)
	}
	if a[0] != (Bar{N: 2, Up: 2}) || a[1] != (Bar{N: 2, Up: 1}) || a[2] != (Bar{}) || a[3] != (Bar{N: 2, Up: 2}) {
		t.Fatalf("bars: %+v", a)
	}
	// A subscription config has its own bars, and the subscription sums its configs.
	if x := bars["sub/x"]; len(x) != 4 || x[0] != (Bar{N: 1, Up: 1}) {
		t.Fatalf("config: %+v", x)
	}
	if sub := bars["sub"]; len(sub) != 4 || sub[3] != (Bar{N: 1, Up: 1}) || sub[2] != (Bar{}) {
		t.Fatalf("subscription: %+v", sub)
	}
}

// Past raw retention the bars come from the 5-minute rollups.
func TestCheckBarsUsesRollupsPastRawRetention(t *testing.T) {
	s, ctx := open(t), t.Context()
	to := time.Now().Truncate(time.Hour)
	from := to.Add(-72 * time.Hour)
	at := from.Add(10 * time.Minute)
	if err := s.WriteSamples(ctx, []Sample{{Check: "a", Probe: "ru", At: at, Up: false}, {Check: "a", Probe: "de", At: at, Up: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Rollup(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM samples`); err != nil { // as if raw retention had passed
		t.Fatal(err)
	}
	bars, err := s.CheckBars(ctx, from, to, 72)
	if err != nil {
		t.Fatal(err)
	}
	if a := bars["a"]; len(a) != 72 || a[0] != (Bar{N: 2, Up: 1}) {
		t.Fatalf("bars from rollups: %+v", a[:2])
	}
}

// A day's bars come from the 5-minute rollups, kept while raw rows are too:
// each bucket goes to the bar its middle falls in.
func TestCheckBarsDayReadsRollups(t *testing.T) {
	s, ctx := open(t), t.Context()
	// Every bar edge falls 2 minutes into a 5-minute bucket.
	to := time.Now().Truncate(5 * time.Minute).Add(2 * time.Minute)
	from := to.Add(-24 * time.Hour)
	edge := from.Add(30 * time.Minute) // between bars 0 and 1
	if err := s.WriteSamples(ctx, []Sample{
		{Check: "a", Probe: "ru", At: edge.Add(-3 * time.Minute), Up: false}, // its bucket's middle is before the edge
		{Check: "a", Probe: "ru", At: edge.Add(-time.Minute), Up: true},      // its bucket's middle is after it
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Rollup(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM samples`); err != nil { // only the rollups can answer
		t.Fatal(err)
	}
	bars, err := s.CheckBars(ctx, from, to, 48)
	if err != nil {
		t.Fatal(err)
	}
	if a := bars["a"]; len(a) != 48 || a[0] != (Bar{N: 1}) || a[1] != (Bar{N: 1, Up: 1}) {
		t.Fatalf("bars from rollups: %+v", a[:2])
	}
}

// Bars shorter than barsRollupStep count raw rows, up to the last one written.
func TestCheckBarsShortBarsReadRaw(t *testing.T) {
	s, ctx := open(t), t.Context()
	to := time.Now().Truncate(time.Minute)
	from := to.Add(-time.Hour)
	if err := s.WriteSamples(ctx, []Sample{
		{Check: "a", Probe: "ru", At: from.Add(time.Minute), Up: true},
		{Check: "a", Probe: "ru", At: to.Add(-time.Minute), Up: false},
	}); err != nil {
		t.Fatal(err)
	}
	bars, err := s.CheckBars(ctx, from, to, 12) // 5-minute bars, no rollup yet
	if err != nil {
		t.Fatal(err)
	}
	if a := bars["a"]; len(a) != 12 || a[0] != (Bar{N: 1, Up: 1}) || a[11] != (Bar{N: 1}) {
		t.Fatalf("bars from raw rows: %+v", a)
	}
}
