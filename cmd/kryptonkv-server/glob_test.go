package main

import (
	"math/rand"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refGlob is a plain recursive matcher with Redis's semantics, used to check
// the bitset matcher against.
func refGlob(p, s string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for len(p) > 1 && p[1] == '*' {
				p = p[1:]
			}
			if len(p) == 1 {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if refGlob(p[1:], s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(s) == 0 {
				return false
			}
			s, p = s[1:], p[1:]
		case '[':
			if len(s) == 0 {
				return false
			}
			set, next := parseGlobSet(p, 1)
			if !set[s[0]] {
				return false
			}
			s, p = s[1:], p[next:]
		default:
			c := p[0]
			if c == '\\' && len(p) >= 2 {
				p = p[1:]
				c = p[0]
			}
			if len(s) == 0 || s[0] != c {
				return false
			}
			s, p = s[1:], p[1:]
		}
	}
	return len(s) == 0
}

func TestGlobMatchesRedisSemantics(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"*", "", true},
		{"*", "anything/at/all", true},
		{"user:*", "user:1/2", true}, // unlike path.Match, * crosses '/'
		{"h?llo", "hello", true},
		{"h?llo", "hllo", false},
		{"h[ae]llo", "hallo", true},
		{"h[ae]llo", "hillo", false},
		{"h[^e]llo", "hallo", true},
		{"h[^e]llo", "hello", false},
		{"h[a-b]llo", "hbllo", true},
		{"h[b-a]llo", "hallo", true}, // a reversed range still works
		{`h\*llo`, "h*llo", true},
		{`h\*llo`, "hxllo", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"**a", "ba", true},
		{"", "", true},
		{"", "x", false},
		{`a\`, `a\`, true}, // a trailing lone backslash is itself
		{"[ab", "b", true}, // an unterminated set runs to the end
		{"é?", "é", false}, // ? is one byte, as in Redis; é is two
		{"é*", "éa", true},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, compileGlob(c.pattern).matches(c.s), "pattern %q on %q", c.pattern, c.s)
	}
}

func TestGlobAgreesWithReferenceOnRandomInput(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []string{"a", "b", "c", "*", "?", "[ab]", "[^a]", "[a-c]", `\*`, "/"}
	keyAlphabet := "abc/*"
	for range 20000 {
		var p strings.Builder
		for range rng.Intn(8) {
			p.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		var k strings.Builder
		for range rng.Intn(9) {
			k.WriteByte(keyAlphabet[rng.Intn(len(keyAlphabet))])
		}
		require.Equal(t, refGlob(p.String(), k.String()), compileGlob(p.String()).matches(k.String()),
			"pattern %q on %q", p.String(), k.String())
	}
}

func TestGlobWorksAcrossStateWordBoundaries(t *testing.T) {
	// 130 positions need three words in the state set; the bits carry across.
	pattern := strings.Repeat("a?", 64) + "*z"
	key := strings.Repeat("ab", 64) + "xxxz"
	assert.True(t, compileGlob(pattern).matches(key))
	assert.False(t, compileGlob(pattern).matches(key[:len(key)-1]))

	longest := strings.Repeat("?", maxPatternLen)
	assert.True(t, compileGlob(longest).matches(strings.Repeat("x", maxPatternLen)))
	assert.False(t, compileGlob(longest).matches(strings.Repeat("x", maxPatternLen-1)))
}

// The review's example: KEYS *aaaa…(90)b over 200k ~100-byte keys took 5.5 s
// with path.Match. This matcher must not slow down with the pattern.
func TestGlobCostDoesNotGrowWithAdversarialPattern(t *testing.T) {
	key := strings.Repeat("a", 100)
	g := compileGlob("*" + strings.Repeat("a", 90) + "b")
	start := time.Now()
	for range 200000 {
		if g.matches(key) {
			t.Fatal("must not match")
		}
	}
	assert.Less(t, time.Since(start), 2*time.Second, "200k keys must take well under the 5.5 s path.Match needed")
}

func TestKeysAndScanRefuseOverlongPatterns(t *testing.T) {
	store := NewDatastore()
	setCommand(store, []string{"k", "v"})
	long := strings.Repeat("a", maxPatternLen+1)

	assert.Equal(t, errPatternTooLong, keysCommand(store, []string{long}))
	assert.Equal(t, errPatternTooLong, scanCommand(store, []string{"0", "MATCH", long}))
	assert.Equal(t, errPatternTooLong, configGet(store, []string{long}))
	hsetCommand(store, []string{"h", "f", "v"})
	assert.Equal(t, errPatternTooLong, hscanCommand(store, []string{"h", "0", "MATCH", long}))

	assert.Equal(t, arrayReply(bulkString("k")), keysCommand(store, []string{"k"}))
	assert.Equal(t, arrayReply(), keysCommand(store, []string{strings.Repeat("?", maxPatternLen)}), "a pattern at the limit is still accepted")
}

// Every pattern of a CONFIG GET was compiled before any was tried and all of them kept: a million of "?a" (7 MB
// on the wire) held 2.3 GB (review round 15, R15-2). They are compiled one at a time now.
func TestConfigGetDoesNotHoldEveryCompiledPatternAtOnce(t *testing.T) {
	store := NewDatastore()
	want := configGet(store, []string{"*"})

	patterns := make([]string, 300000)
	for i := range patterns {
		patterns[i] = "?a"
	}
	var before, peak runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	reply := configGet(store, patterns)
	runtime.ReadMemStats(&peak)
	assert.Equal(t, arrayReply(), reply, "no key is two characters long")
	// 300k patterns held at 2.4 KB each would be 700 MB; one at a time is garbage as it goes.
	assert.Less(t, int64(peak.HeapSys)-int64(before.HeapSys), int64(200<<20), "heap grew as if every pattern were kept")

	// Same answers as before: sorted, deduplicated, whatever order the patterns come in, and an overlong
	// pattern anywhere is still refused.
	assert.Equal(t, want, configGet(store, []string{"*", "max*", "*", "nosuch"}))
	assert.Equal(t, want, configGet(store, append(patterns[:1000:1000], "*")), "a match after many that did not")
	assert.Equal(t, errPatternTooLong, configGet(store, []string{"*", strings.Repeat("a", maxPatternLen+1)}))
	assert.Equal(t, errPatternTooLong, configGet(store, append(patterns[:1000:1000], strings.Repeat("a", maxPatternLen+1))))
}
