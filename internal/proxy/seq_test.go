package proxy

import (
	"math/rand"
	"testing"
)

func TestSeqMap(t *testing.T) {
	var s seqMap
	for up := int64(1); up <= 10; up++ {
		if !s.advance(up) {
			t.Fatalf("advance(%d) refused", up)
		}
		if up == 3 || up == 4 || up == 9 {
			s.dropLast()
		}
	}
	for up, want := range map[int64]int64{-1: 0, 0: 0, 1: 1, 2: 2, 3: 2, 4: 2, 5: 3, 8: 6, 9: 6, 10: 7, 99: 7} {
		if got := s.client(up); got != want {
			t.Errorf("client(%d) = %d, want %d", up, got, want)
		}
	}
	if s.delivered() != 7 || len(s.runs) != 2 {
		t.Fatalf("delivered %d in runs %v", s.delivered(), s.runs)
	}
	// A seq must be higher than every one before it.
	for _, up := range []int64{10, 9, 0, -5} {
		if s.advance(up) {
			t.Errorf("advance(%d) accepted after 10", up)
		}
	}
	// Numbers the upstream skips count as events not delivered.
	if !s.advance(15) || s.delivered() != 8 || s.client(12) != 7 || s.client(15) != 8 {
		t.Fatalf("after a skip: delivered %d, client(12) = %d", s.delivered(), s.client(12))
	}
}

// Whatever the upstream drops, the runs kept stay bounded, the client's
// numbering of events has no gap, and a response's seq is exact while its
// drops are remembered and never too high once they are forgotten.
func TestSeqMapBounded(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	var s seqMap
	var deliveredUpTo []int64 // by upstream seq: events delivered up to it
	deliveredUpTo = append(deliveredUpTo, 0)
	up, delivered := int64(0), int64(0)
	for range 20 * maxDropRuns {
		up++
		if rng.Intn(50) == 0 { // the upstream skips a few numbers
			for range rng.Intn(3) + 1 {
				up++
				deliveredUpTo = append(deliveredUpTo, delivered)
			}
		}
		if !s.advance(up) {
			t.Fatalf("advance(%d) refused", up)
		}
		if rng.Intn(2) == 0 {
			s.dropLast()
		} else {
			delivered++
			if s.delivered() != delivered {
				t.Fatalf("event %d is the client's %d, want %d", up, s.delivered(), delivered)
			}
		}
		deliveredUpTo = append(deliveredUpTo, delivered)
		if len(s.runs) > maxDropRuns {
			t.Fatalf("%d runs kept", len(s.runs))
		}
	}
	if s.exactFrom == 0 {
		t.Fatal("no runs were forgotten; the test is too short")
	}
	for q := int64(0); q <= up; q++ {
		got, want := s.client(q), deliveredUpTo[q]
		if q >= s.exactFrom && got != want {
			t.Fatalf("client(%d) = %d, want %d", q, got, want)
		}
		if got > want || got < 0 {
			t.Fatalf("client(%d) = %d, more than the %d events delivered by then", q, got, want)
		}
	}
}

// A flood of consecutive drops costs one run.
func TestSeqMapFlood(t *testing.T) {
	var s seqMap
	for up := int64(1); up <= 1_000_000; up++ {
		s.advance(up)
		if up%100_000 != 0 {
			s.dropLast()
		}
	}
	if len(s.runs) != 10 || s.delivered() != 10 || s.client(350_000) != 3 {
		t.Fatalf("%d runs, %d delivered, client(350000) = %d", len(s.runs), s.delivered(), s.client(350_000))
	}
}
