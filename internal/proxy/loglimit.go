package proxy

import (
	"sync"
	"time"
)

// Bounds on the log lines one upstream can cause. The upstream decides how
// many events prexy drops and how many requests it refuses, so without them
// it decides how fast the log grows. A burst is logged line by line, which
// covers ordinary use; a sustained flood then leaves one line every
// logEvery, about 8,640 a day, that says how many lines were left out.
const (
	logBurst = 60
	logEvery = 10 * time.Second
)

// logLimiter is a token bucket for log lines. The zero value is ready to use.
type logLimiter struct {
	now func() time.Time // time.Now if nil

	mu      sync.Mutex
	spent   int       // lines logged and not yet earned back
	last    time.Time // when spent was last brought up to date
	skipped int       // lines left out since the last one logged
}

// allow reports whether a line may be logged now, and how many were left out
// since the last one that was.
func (l *logLimiter) allow() (ok bool, skipped int) {
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	t := now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if earned := int(t.Sub(l.last) / logEvery); earned >= l.spent {
		l.spent, l.last = 0, t
	} else {
		l.spent, l.last = l.spent-earned, l.last.Add(time.Duration(earned)*logEvery)
	}
	if l.spent >= logBurst {
		l.skipped++
		return false, 0
	}
	l.spent++
	skipped, l.skipped = l.skipped, 0
	return true, skipped
}

// log calls logf with msg and args if a line may be logged now. It adds the
// number of lines left out before it, if any.
func (l *logLimiter) log(logf func(msg string, args ...any), msg string, args ...any) {
	ok, skipped := l.allow()
	if !ok {
		return
	}
	if skipped > 0 {
		args = append(args[:len(args):len(args)], "lines_left_out", skipped)
	}
	logf(msg, args...)
}

// flush logs how many lines were left out since the last one logged, if any.
func (l *logLimiter) flush(logf func(msg string, args ...any), msg string, args ...any) {
	l.mu.Lock()
	skipped := l.skipped
	l.skipped = 0
	l.mu.Unlock()
	if skipped > 0 {
		logf(msg, append(args[:len(args):len(args)], "lines_left_out", skipped)...)
	}
}
