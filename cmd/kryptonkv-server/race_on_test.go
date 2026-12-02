//go:build race

package main

// raceEnabled is true when the tests are built with the race detector, which
// makes everything several times slower: a test that asserts how fast something
// is has nothing to say there.
const raceEnabled = true
