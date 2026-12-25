package proxy

import (
	"fmt"
	"testing"
	"time"
)

func TestLogLimiter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := &logLimiter{now: func() time.Time { return now }}
	var lines []string
	logf := func(msg string, args ...any) { lines = append(lines, fmt.Sprint(msg, args)) }

	// A burst is logged line by line, and what follows is counted.
	for i := range logBurst + 1000 {
		l.log(logf, "dropped", "n", i)
	}
	if len(lines) != logBurst {
		t.Fatalf("%d lines logged, want %d", len(lines), logBurst)
	}
	// A flood then leaves one line every logEvery, with the number left out.
	for range 5 {
		now = now.Add(logEvery)
		for range 1000 {
			l.log(logf, "dropped")
		}
	}
	if len(lines) != logBurst+5 {
		t.Fatalf("%d lines logged, want %d", len(lines), logBurst+5)
	}
	if got, want := lines[logBurst], "dropped[lines_left_out 1000]"; got != want {
		t.Fatalf("line after the burst: %q, want %q", got, want)
	}
	// The count of the lines never logged comes out at the end.
	l.flush(logf, "left out")
	l.flush(logf, "left out")
	if got, want := lines[len(lines)-1], "left out[lines_left_out 999]"; len(lines) != logBurst+6 || got != want {
		t.Fatalf("flush: %d lines, last %q, want %q", len(lines), got, want)
	}
	// After a quiet spell a full burst is available again.
	now = now.Add(logBurst * logEvery)
	lines = nil
	for range 2 * logBurst {
		l.log(logf, "dropped")
	}
	if len(lines) != logBurst {
		t.Fatalf("%d lines logged after a quiet spell, want %d", len(lines), logBurst)
	}
}
