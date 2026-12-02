package main

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// logLimiter keeps what a peer can make the server log from filling the log: a
// loop of connections that fail a TLS handshake, send HTTP at the port, or drop
// mid-reply cost one line each, as fast as it can open them, and with them go the
// lines that matter. Each kind of line is let through up to burst
// times in every window; the rest are counted, and the count is logged when the
// next window opens.
type logLimiter struct {
	mu     sync.Mutex
	window time.Duration
	burst  int
	now    func() time.Time
	out    func(format string, args ...any)
	kinds  map[string]*logKind
}

type logKind struct {
	windowStart time.Time
	count       int
	suppressed  int
}

func newLogLimiter(window time.Duration, burst int) *logLimiter {
	return &logLimiter{window: window, burst: burst, now: time.Now, out: log.Printf, kinds: make(map[string]*logKind)}
}

// connLog is the limiter for per-connection lines. The kinds are a fixed set, one
// for each place that uses it, so it cannot grow with what peers send.
var connLog = newLogLimiter(10*time.Second, 5)

// Printf logs the line unless kind has used up its burst in this window.
func (l *logLimiter) Printf(kind, format string, args ...any) {
	l.mu.Lock()
	k := l.kinds[kind]
	if k == nil {
		k = &logKind{}
		l.kinds[kind] = k
	}
	now := l.now()
	summary := ""
	if now.Sub(k.windowStart) >= l.window {
		if k.suppressed > 0 {
			summary = fmt.Sprintf("cache store: %d more %q lines in the last %s were not logged", k.suppressed, kind, l.window)
		}
		k.windowStart, k.count, k.suppressed = now, 0, 0
	}
	allowed := k.count < l.burst
	if allowed {
		k.count++
	} else {
		k.suppressed++
	}
	l.mu.Unlock()

	if summary != "" {
		l.out("%s", summary)
	}
	if allowed {
		l.out(format, args...)
	}
}
