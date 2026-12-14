package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Bar is one bucket of a check's pulse: how many results it had across all
// probes and how many were up. Worst is filled by the API from incidents.
type Bar struct {
	N     int    `json:"n"`
	Up    int    `json:"up"`
	Worst string `json:"worst,omitempty"`
}

// CheckBars splits [from, to) into equal buckets and counts every check's
// results in each, in one query. A subscription config ("sub/cfg") has its
// own bars, and the subscription ("sub") gets the sum of its configs'. Each
// gets exactly buckets bars; an empty bucket is a zero Bar. Bars of
// barsRollupStep and more are counted from the rollups.
func (s *Store) CheckBars(ctx context.Context, from, to time.Time, buckets int) (map[string][]Bar, error) {
	if buckets <= 0 || !to.After(from) {
		return map[string][]Bar{}, nil
	}
	step := to.Sub(from).Seconds() / float64(buckets)
	table, res := pickTable(from, to, "samples", "samples_5m", "samples_1h")
	if table == "samples" && step >= barsRollupStep.Seconds() {
		table, res = "samples_5m", 300
	}
	count, up, half := "COUNT(*)", "SUM(s.up::int)", int64(0)
	if table != "samples" {
		// A rollup bucket goes to the bar its middle falls in: at most half
		// its width off, where its start would put it up to a whole width
		// late. The current bucket goes to the last bar.
		count, up, half = "SUM(s.n)", "SUM(s.n_up)", res/2
	}
	q := fmt.Sprintf(`SELECT x.check_id, LEAST(FLOOR((EXTRACT(EPOCH FROM s.ts - $1) + %d) / $3)::int, $4 - 1) AS b, %s, %s
		FROM %s s JOIN series x ON x.id = s.series
		WHERE s.ts >= $5 AND s.ts < $2
		GROUP BY 1, 2`, half, count, up, table)
	ctx, done, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	rows, err := s.db.QueryContext(ctx, q, from, to, step, buckets, from.Add(-time.Duration(half)*time.Second))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Bar{}
	for rows.Next() {
		var id string
		var b, n, nUp int
		if err := rows.Scan(&id, &b, &n, &nUp); err != nil {
			return nil, err
		}
		add := func(id string) {
			bars := out[id]
			if bars == nil {
				bars = make([]Bar, buckets)
				out[id] = bars
			}
			bars[b].N += n
			bars[b].Up += nUp
		}
		add(id)
		if sub, _, ok := strings.Cut(id, "/"); ok {
			add(sub)
		}
	}
	return out, rows.Err()
}
