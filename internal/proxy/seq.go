package proxy

import "sort"

// Sequence translation. The upstream numbers the events of a connection 1, 2,
// 3 and so on, and stamps each response with the seq of the last event it had
// queued when the request started. The client must see no gap where prexy
// dropped an event, so prexy numbers the events it delivers itself and
// translates each response's seq to the client's numbering: the number of
// events delivered up to that upstream seq.
//
// Numbering starts again at 1 on every connection, and a client that
// reconnects resumes with a token, not a seq, so nothing here outlives the
// connection.

// maxDropRuns bounds the runs of undelivered events remembered for one
// connection. The upstream decides which events are dropped, so without a
// bound it decides how much prexy keeps. Consecutive drops share one run, so
// a flood of them costs nothing; 1024 runs take 1024 separate stretches of
// drops with delivered events between them.
const maxDropRuns = 1024

// dropRun is a stretch of consecutive upstream seqs that were not delivered.
type dropRun struct {
	first  int64 // upstream seq of the run's first event
	n      int64 // events in the run
	before int64 // events not delivered before the run
}

// seqMap translates upstream seqs to the client's. It is used by one
// goroutine.
type seqMap struct {
	last    int64     // upstream seq of the newest event
	dropped int64     // events up to last that were not delivered
	runs    []dropRun // ascending, never adjacent; at most maxDropRuns
	// Past maxDropRuns the older half of the runs is forgotten. forgotten
	// counts their events, all of which have a seq below exactFrom.
	forgotten int64
	exactFrom int64
}

// advance moves on to the event with upstream seq up, and reports false if
// up is not higher than every seq before it. Numbers the upstream skipped
// count as events that were not delivered.
func (s *seqMap) advance(up int64) bool {
	if up <= s.last {
		return false
	}
	if skipped := up - s.last - 1; skipped > 0 {
		s.drop(s.last+1, skipped)
	}
	s.last = up
	return true
}

// dropLast records that the newest event is not delivered.
func (s *seqMap) dropLast() { s.drop(s.last, 1) }

func (s *seqMap) drop(first, n int64) {
	if k := len(s.runs); k > 0 && s.runs[k-1].first+s.runs[k-1].n == first {
		s.runs[k-1].n += n
	} else {
		if k == maxDropRuns {
			half := s.runs[maxDropRuns/2-1]
			s.forgotten, s.exactFrom = half.before+half.n, half.first+half.n
			s.runs = append(s.runs[:0], s.runs[maxDropRuns/2:]...)
		}
		s.runs = append(s.runs, dropRun{first: first, n: n, before: s.dropped})
	}
	s.dropped += n
}

// delivered is the number of events sent to the client, which is the client's
// seq of the newest of them.
func (s *seqMap) delivered() int64 { return s.last - s.dropped }

// client returns the client's seq for the upstream seq of a response: the
// number of events delivered up to it. A seq beyond the newest event counts
// as the newest: the client has seen nothing later. For a seq older than the
// runs still remembered the answer may be too low, never too high. The client
// then applies an event again on top of a result that already includes it,
// which the protocol requires to be harmless; too high would make it skip
// one.
func (s *seqMap) client(up int64) int64 {
	if up >= s.last {
		return s.delivered()
	}
	if up <= 0 {
		return 0
	}
	i := sort.Search(len(s.runs), func(i int) bool { return s.runs[i].first > up })
	if i > 0 {
		r := s.runs[i-1]
		return up - r.before - min(r.n, up-r.first+1)
	}
	if up < s.exactFrom {
		return max(0, up-s.forgotten)
	}
	return up - s.forgotten
}
