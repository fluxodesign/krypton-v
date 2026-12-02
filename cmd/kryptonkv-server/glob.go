package main

// Glob matching for KEYS, SCAN/HSCAN/SSCAN/ZSCAN MATCH and CONFIG GET, with
// Redis's syntax: * (any run of bytes, including none), ? (any one byte),
// [abc] / [a-z] / [^abc] (a set, a range, a negated set) and \x (x itself).
// Matching is by byte, as in Redis, and unlike path.Match a * also matches '/'.
//
// path.Match backtracks, so a client-supplied pattern such as "*aaaa…b" costs
// key length × pattern length per key, and KEYS runs it against every key on the
// one goroutine every client shares. This matcher instead runs the pattern as a
// small NFA held in a bitset (Shift-And), so a match costs about
// len(key) × len(pattern)/64 whatever the pattern looks like. Patterns are also
// capped at maxPatternLen, which keeps the bitset to a handful of words.

const (
	// maxPatternLen is the longest glob accepted. Real patterns are short; the
	// cap bounds the compile cost and the NFA's size.
	maxPatternLen = 256

	// globWords is how many 64-bit words the NFA state set needs: one bit per
	// pattern position plus the accepting position.
	globWords = (maxPatternLen + 1 + 63) / 64
)

const errPatternTooLong = "-ERR pattern is too long (maximum 256 bytes)\r\n"

// globMatcher is a compiled pattern. Build it once per command, not per key.
type globMatcher struct {
	matchAll bool   // the pattern is "*"
	literal  string // the pattern has no wildcards: match by equality
	isLit    bool

	words int
	// masks[c*words : (c+1)*words] has bit i set when pattern position i
	// consumes byte c (a literal, ?, or a set; never a star).
	masks  []uint64
	star   [globWords]uint64 // bit i set when position i is a *
	accept int               // the bit set once the whole pattern has matched
}

// compileGlob compiles pattern, which must be at most maxPatternLen bytes
// (callers check, so they can report it). Like Redis it never fails: a
// malformed pattern, such as an unterminated [, is read as leniently as Redis
// does.
func compileGlob(pattern string) *globMatcher {
	if pattern == "*" {
		return &globMatcher{matchAll: true}
	}

	type token struct {
		star bool
		set  *[256]bool // nil with !star means "any byte"
	}
	var tokens []token
	literal := true
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '*':
			literal = false
			if n := len(tokens); n == 0 || !tokens[n-1].star { // a run of stars is one star
				tokens = append(tokens, token{star: true})
			}
			i++
		case '?':
			literal = false
			tokens = append(tokens, token{})
			i++
		case '[':
			literal = false
			set, next := parseGlobSet(pattern, i+1)
			tokens = append(tokens, token{set: set})
			i = next
		default:
			c := pattern[i]
			if c == '\\' && i+1 < len(pattern) {
				i++
				c = pattern[i]
			}
			var set [256]bool
			set[c] = true
			tokens = append(tokens, token{set: &set})
			i++
		}
	}
	if literal { // only plain bytes and escapes: compare directly
		b := make([]byte, 0, len(tokens))
		for _, t := range tokens {
			for c := 0; c < 256; c++ {
				if t.set[c] {
					b = append(b, byte(c))
				}
			}
		}
		return &globMatcher{isLit: true, literal: string(b)}
	}

	g := &globMatcher{accept: len(tokens), words: (len(tokens) + 1 + 63) / 64}
	g.masks = make([]uint64, 256*g.words)
	for i, t := range tokens {
		switch {
		case t.star:
			g.star[i/64] |= 1 << (i % 64)
		case t.set == nil:
			for c := 0; c < 256; c++ {
				g.masks[c*g.words+i/64] |= 1 << (i % 64)
			}
		default:
			for c := 0; c < 256; c++ {
				if t.set[c] {
					g.masks[c*g.words+i/64] |= 1 << (i % 64)
				}
			}
		}
	}
	return g
}

// parseGlobSet reads a [...] set whose first byte after the bracket is at
// pattern[i], returning the set and the index just past it. It follows Redis:
// ^ negates, a-b is a range (either order), \x is x, and a set left open runs
// to the end of the pattern.
func parseGlobSet(pattern string, i int) (*[256]bool, int) {
	var set [256]bool
	negate := i < len(pattern) && pattern[i] == '^'
	if negate {
		i++
	}
	for i < len(pattern) {
		switch {
		case pattern[i] == '\\' && i+1 < len(pattern):
			set[pattern[i+1]] = true
			i += 2
		case pattern[i] == ']':
			i++
			goto done
		case i+2 < len(pattern) && pattern[i+1] == '-':
			lo, hi := pattern[i], pattern[i+2]
			if lo > hi {
				lo, hi = hi, lo
			}
			for c := int(lo); c <= int(hi); c++ {
				set[c] = true
			}
			i += 3
		default:
			set[pattern[i]] = true
			i++
		}
	}
done:
	if negate {
		for c := range set {
			set[c] = !set[c]
		}
	}
	return &set, i
}

// matches reports whether s matches the pattern, in time linear in len(s).
func (g *globMatcher) matches(s string) bool {
	switch {
	case g.matchAll:
		return true
	case g.isLit:
		return s == g.literal
	}

	w := g.words
	var d [globWords]uint64
	d[0] = 1 // before the first position
	g.closure(&d)
	for i := 0; i < len(s); i++ {
		mask := g.masks[int(s[i])*w : int(s[i])*w+w]
		var nd [globWords]uint64
		var carry uint64
		for j := 0; j < w; j++ {
			consumed := d[j] & mask[j] // positions that accept this byte move on one
			nd[j] = consumed<<1 | carry | d[j]&g.star[j]
			carry = consumed >> 63
		}
		g.closure(&nd)
		d = nd
		var anyVar uint64
		for j := 0; j < w; j++ {
			anyVar |= d[j]
		}
		if anyVar == 0 {
			return false
		}
	}
	return d[g.accept/64]&(1<<(g.accept%64)) != 0
}

// closure adds, for every active * position, the position after it: a star can
// match nothing. Runs of stars are collapsed at compile time, so one pass does.
func (g *globMatcher) closure(d *[globWords]uint64) {
	var carry uint64
	for j := 0; j < g.words; j++ {
		s := d[j] & g.star[j]
		d[j] |= s<<1 | carry
		carry = s >> 63
	}
}
