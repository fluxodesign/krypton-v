package main

import (
	mathrand "math/rand"
	"sort"
)

// A collection a pick is made from is visited, not copied. HRANDFIELD and
// SRANDMEMBER built a slice of every field or member to take a few of them
// (16 bytes a member, for a count of 1), and took the first N of Go's map order
// for a positive count, which is not uniform: the same members come up together
// (review round 5). visit calls yield for each element until it returns false.
type visitFunc func(yield func(string) bool)

// selectionSamplingShare is the share of a collection, as 1/n, above which pickDistinct walks
// the whole of it rather than choose positions first.
const selectionSamplingShare = 16

// pickDistinct returns n distinct elements of a collection of the given size,
// each subset as likely as any other (reservoir sampling), holding only n of them
// as it goes. A count of the whole collection or more returns all of it.
func pickDistinct(size, n int, visit visitFunc) []string {
	if n <= 0 || size <= 0 {
		return nil
	}
	if n >= size {
		all := make([]string, 0, size)
		visit(func(s string) bool { all = append(all, s); return true })
		return all
	}
	if n == 1 {
		// One uniform element needs one random position and a walk that stops
		// there, not the reservoir's pass over the whole collection (28 ms on a
		// million members, twice what this costs on average).
		return pickWithRepeats(size, 1, visit)
	}
	// A count that is a large share of the collection is taken in one pass with no map and
	// no sort: element i is kept with probability (still wanted) / (still to come), which
	// makes every subset of n as likely as any other (selection sampling, Knuth's
	// algorithm S). Floyd's algorithm below builds a map of n entries and sorts n positions,
	// and for a count near the size of the set that was 345 ms and 210 MB on a million
	// members, against 33 ms and the answer alone (review round 11, R11-M4).
	if n > size/selectionSamplingShare {
		picks := make([]string, 0, n)
		index := 0
		visit(func(s string) bool {
			if mathrand.Int63n(int64(size-index)) < int64(n-len(picks)) {
				picks = append(picks, s)
			}
			index++
			return len(picks) < n
		})
		return picks
	}
	// n distinct positions, every subset as likely as any other (Floyd's algorithm),
	// read in one pass that stops at the last of them. The reservoir this replaced
	// drew a random number for every member of the collection, 33 ms for
	// SRANDMEMBER s 2 on a million members (review round 7, R7-L7).
	chosen := make(map[int]struct{}, n)
	for j := size - n; j < size; j++ {
		t := mathrand.Intn(j + 1)
		if _, taken := chosen[t]; taken {
			t = j
		}
		chosen[t] = struct{}{}
	}
	positions := make([]int, 0, n)
	for p := range chosen {
		positions = append(positions, p)
	}
	sort.Ints(positions)
	picks := make([]string, 0, n)
	next, index := 0, 0
	visit(func(s string) bool {
		if positions[next] == index {
			picks = append(picks, s)
			next++
		}
		index++
		return next < n
	})
	return picks
}

// pickWindow is how many elements pickOne chooses among.
const pickWindow = 8

// pickOne returns one element of the collection without walking it: it takes the
// first pickWindow elements of the visit, which starts at a random place, and
// picks uniformly among them. Taking only the first, as SRANDMEMBER and HRANDFIELD
// without a count and SPOP did, favours whatever follows a run of empty slots in
// the map: after a block of members was deleted, 200,000 draws from 700 members
// came up 71 to 1,757 times each, against 286 expected. Choosing among a few
// spreads that over them. It is not uniform, and cannot be without a walk (a
// uniform pick costs half the collection on average, which is what a count of 1
// does); an indexable member list would be needed (review round 7, R7-L8).
func pickOne(visit visitFunc) (string, bool) {
	var window [pickWindow]string
	n := 0
	visit(func(s string) bool {
		window[n] = s
		n++
		return n < pickWindow
	})
	if n == 0 {
		return "", false
	}
	return window[mathrand.Intn(n)], true
}

// pickWithRepeats returns exactly n elements, each chosen uniformly and
// independently, so one may come up more than once. It draws n positions first and
// reads the elements at them in one pass, so it does not copy the collection
// unless the collection is no larger than the answer.
func pickWithRepeats(size, n int, visit visitFunc) []string {
	if n <= 0 || size <= 0 {
		return nil
	}
	picks := make([]string, n)
	if size <= n {
		all := make([]string, 0, size)
		visit(func(s string) bool { all = append(all, s); return true })
		for i := range picks {
			picks[i] = all[mathrand.Intn(len(all))]
		}
		return picks
	}
	type slot struct{ index, pos int }
	slots := make([]slot, n)
	for i := range slots {
		slots[i] = slot{index: mathrand.Intn(size), pos: i}
	}
	sort.Slice(slots, func(a, b int) bool { return slots[a].index < slots[b].index })
	next, index := 0, 0
	visit(func(s string) bool {
		for next < n && slots[next].index == index {
			picks[slots[next].pos] = s
			next++
		}
		index++
		return next < n
	})
	return picks
}
