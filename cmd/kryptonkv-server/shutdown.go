package main

import (
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// shutdownTrigger is how the server's own code asks it to shut down. The RESP
// SHUTDOWN command used to signal the process with SIGTERM, which made it
// indistinguishable from an operator's signal: a second SHUTDOWN, or a supervisor
// stopping the process once after a client had, counted as the "second signal"
// that exits at once, in the middle of the final save (review round 6, P-M3). An
// in-process request is not a signal, and asking again changes nothing.
type shutdownTrigger struct {
	once sync.Once
	ch   chan struct{}
}

func newShutdownTrigger() *shutdownTrigger {
	return &shutdownTrigger{ch: make(chan struct{})}
}

// Fire requests the shutdown; calls after the first are no-ops.
func (t *shutdownTrigger) Fire() { t.once.Do(func() { close(t.ch) }) }

// C is closed once a shutdown has been requested.
func (t *shutdownTrigger) C() <-chan struct{} { return t.ch }

// shutdownSignals are the signals that start a shutdown. SIGHUP is included so a
// closed terminal or ssh session saves the cache store instead of killing the
// process with no save (review round 6, P-L1), unless the process was started
// with SIGHUP ignored (nohup): registering for it would undo that.
func shutdownSignals() []os.Signal {
	sigs := []os.Signal{syscall.SIGTERM, syscall.SIGINT}
	if !signal.Ignored(syscall.SIGHUP) {
		sigs = append(sigs, syscall.SIGHUP)
	}
	return sigs
}

// awaitShutdown blocks until a signal or trig starts the shutdown, and returns
// which. From then on it watches for an operator's escalation, calling exit(1):
//
//   - when a signal started the shutdown, the next SIGTERM or SIGINT escalates: the
//     operator is looking at a shutdown that is not finishing (a stuck drain or
//     save) and wants out (review round 4, R4-7). What is not saved by then is
//     lost, as it would be to a kill;
//   - when trig started it (a client's SHUTDOWN), no operator has signalled yet, so
//     the first SIGTERM or SIGINT is only a supervisor's stop request for a process
//     that is already stopping, and is absorbed; the one after it escalates.
//
// SIGHUP only ever starts a shutdown. It never escalates: a session that is
// closing can deliver one at any time, and must not abort the save it asked for.
func awaitShutdown(sigs <-chan os.Signal, trig *shutdownTrigger, exit func(int)) (cause string) {
	needed := 1 // SIGTERM/SIGINT still to come before one escalates
	select {
	case sig := <-sigs:
		cause = "signal " + sig.String()
	case <-trig.C():
		cause = "the SHUTDOWN command"
		needed = 2
	}
	go func() {
		for needed > 0 {
			sig := <-sigs
			if sig == syscall.SIGHUP {
				log.Println("Received SIGHUP while shutting down; ignoring it")
				continue
			}
			if needed--; needed > 0 {
				log.Printf("Received %v while shutting down for %s; the shutdown is already in progress. Send it again to exit now without waiting for it", sig, cause)
			}
		}
		log.Println("Received a second shutdown signal; exiting now without waiting for the shutdown in progress")
		exit(1)
	}()
	return cause
}
