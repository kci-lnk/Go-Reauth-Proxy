package gatewaylog

import (
	"context"
	"go-reauth-proxy/pkg/models"
	"testing"
	"time"
)

func TestEventWindow(t *testing.T) {
	q, err := normalizeRangeQuery(RangeQuery{From: "2026-01-01T23:55:00Z", To: "2026-01-02T00:05:00Z", ClientIP: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"2026-01-01T23:55:00Z", "2026-01-02T00:05:00Z", "2026-01-02T08:00:00+08:00"} {
		if !matchesRangeFilters(Entry{ClientIP: q.ClientIP, Time: s}, q) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"", "2026-01-01T23:54:59Z", "2026-01-02T00:05:00.001Z"} {
		if matchesRangeFilters(Entry{ClientIP: q.ClientIP, Time: s}, q) {
			t.Fatal(s)
		}
	}
	other := q
	other.endAt = other.endAt.Add(1)
	if rangeQueryKey(q) == rangeQueryKey(other) {
		t.Fatal("shared cursor")
	}
}

func TestContextPagesAcrossLocalMidnight(t *testing.T) {
	m := NewManager(t.TempDir(), models.LoggingConfig{})
	t.Cleanup(m.Close)
	ip := "192.0.2.1"
	midnight := time.Date(2026, 9, 22, 0, 0, 0, 0, time.Local)
	stamp := func(minute int) string {
		return midnight.Add(time.Duration(minute) * time.Minute).UTC().Format(time.RFC3339)
	}
	rangeTestFile(t, m, "2026-09-21.log", Entry{Time: stamp(-6), ClientIP: ip}, Entry{Time: stamp(-5), ClientIP: ip, Path: "/first"})
	rangeTestFile(t, m, "2026-09-22.log", Entry{Time: stamp(0), ClientIP: "192.0.2.2"}, Entry{Time: stamp(5), ClientIP: ip, Path: "/last"}, Entry{Time: stamp(6), ClientIP: ip})
	q := RangeQuery{From: stamp(-5), To: stamp(5), ClientIP: ip, Limit: 1}
	for i, want := range []string{"/last", "/first"} {
		result, err := m.QueryRangeContext(context.Background(), q)
		if err != nil || len(result.Items) != 1 || result.Items[0].Path != want || result.HasMore != (i == 0) {
			t.Fatalf("page %d: %+v, %v", i, result, err)
		}
		q.Cursor = result.NextCursor
	}
}
