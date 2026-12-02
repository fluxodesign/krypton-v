package main

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// --- what a peer can make the server log is limited ---------------

func testLimiter(window time.Duration, burst int) (*logLimiter, *[]string, *time.Time) {
	var lines []string
	clock := time.Unix(1000, 0)
	l := newLogLimiter(window, burst)
	l.now = func() time.Time { return clock }
	l.out = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	return l, &lines, &clock
}

func TestLogLimiterLetsABurstThroughAndCountsTheRest(t *testing.T) {
	l, lines, clock := testLimiter(10*time.Second, 3)

	for i := 0; i < 10; i++ {
		l.Printf("handshake", "handshake %d failed", i)
	}
	assert.Equal(t, []string{"handshake 0 failed", "handshake 1 failed", "handshake 2 failed"}, *lines, "three of ten")

	*clock = clock.Add(11 * time.Second) // the next window
	l.Printf("handshake", "handshake %d failed", 10)
	assert.Len(t, *lines, 5)
	assert.Contains(t, (*lines)[3], "7 more", "what was held back is said, once")
	assert.Contains(t, (*lines)[3], `"handshake"`)
	assert.Equal(t, "handshake 10 failed", (*lines)[4])
}

func TestLogLimiterKindsDoNotUseUpEachOthersBursts(t *testing.T) {
	l, lines, _ := testLimiter(10*time.Second, 1)

	l.Printf("a", "a1")
	l.Printf("a", "a2")
	l.Printf("b", "b1")

	assert.Equal(t, []string{"a1", "b1"}, *lines, "a flood of one kind of line does not hide another")
}

func TestLogLimiterQuietPeriodsLogEverything(t *testing.T) {
	l, lines, clock := testLimiter(10*time.Second, 2)
	for i := 0; i < 20; i++ {
		l.Printf("k", "line %d", i)
		*clock = clock.Add(11 * time.Second) // one a window: nothing is ever held back
	}
	assert.Len(t, *lines, 20)
}

func TestLogLimiterDoesNotGrowWithWhatPeersSend(t *testing.T) {
	l, _, _ := testLimiter(time.Second, 1)
	for i := 0; i < 1000; i++ {
		// the peer's address is in the text, not in the kind
		l.Printf("cross-protocol", "attack from 10.0.%d.%d", i/256, i%256)
	}
	assert.Len(t, l.kinds, 1)
	_ = strconv.Itoa
}
