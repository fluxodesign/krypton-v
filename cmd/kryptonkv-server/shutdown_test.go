package main

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- unit: what counts as the second signal (review round 6, P-M3 and P-L1) --------

type exitRecorder struct {
	code  atomic.Int32
	fired chan struct{}
}

func newExitRecorder() *exitRecorder { return &exitRecorder{fired: make(chan struct{}, 1)} }

func (e *exitRecorder) exit(code int) {
	e.code.Store(int32(code))
	e.fired <- struct{}{}
}

func (e *exitRecorder) exited(wait time.Duration) bool {
	select {
	case <-e.fired:
		return true
	case <-time.After(wait):
		return false
	}
}

func TestShutdownTriggerFiresOnceAndAskingAgainChangesNothing(t *testing.T) {
	trig := newShutdownTrigger()
	select {
	case <-trig.C():
		t.Fatal("fired before it was asked to")
	default:
	}
	trig.Fire()
	trig.Fire() // a second client's SHUTDOWN: must not panic closing a closed channel
	select {
	case <-trig.C():
	default:
		t.Fatal("did not fire")
	}
}

func TestASignalStartsTheShutdownAndTheNextOneEscalates(t *testing.T) {
	sigs := make(chan os.Signal, 4)
	rec := newExitRecorder()
	sigs <- syscall.SIGTERM
	cause := awaitShutdown(sigs, newShutdownTrigger(), rec.exit)
	assert.Contains(t, cause, "terminated")

	assert.False(t, rec.exited(100*time.Millisecond), "one signal starts it; it does not also end it")
	sigs <- syscall.SIGINT
	require.True(t, rec.exited(2*time.Second), "a second signal exits")
	assert.EqualValues(t, 1, rec.code.Load())
}

func TestAClientShutdownIsNotASignalAndOneSupervisorStopDoesNotEndTheSave(t *testing.T) {
	sigs := make(chan os.Signal, 4)
	rec := newExitRecorder()
	trig := newShutdownTrigger()
	trig.Fire()
	assert.Equal(t, "the SHUTDOWN command", awaitShutdown(sigs, trig, rec.exit))

	trig.Fire() // a second client's SHUTDOWN
	assert.False(t, rec.exited(100*time.Millisecond), "asking again is not an escalation")

	sigs <- syscall.SIGTERM // the supervisor stopping a process that is already stopping
	assert.False(t, rec.exited(100*time.Millisecond), "one stop request must not abort the final save")

	sigs <- syscall.SIGTERM // the operator, impatient
	require.True(t, rec.exited(2*time.Second))
	assert.EqualValues(t, 1, rec.code.Load())
}

func TestSIGHUPStartsAShutdownButNeverEscalatesOne(t *testing.T) {
	sigs := make(chan os.Signal, 4)
	rec := newExitRecorder()
	sigs <- syscall.SIGHUP
	cause := awaitShutdown(sigs, newShutdownTrigger(), rec.exit)
	assert.Contains(t, cause, "hangup")

	sigs <- syscall.SIGHUP // a session still closing
	sigs <- syscall.SIGHUP
	assert.False(t, rec.exited(150*time.Millisecond), "a closing terminal must not abort the save it asked for")
	sigs <- syscall.SIGTERM
	require.True(t, rec.exited(2*time.Second), "SIGTERM after it still escalates")

	// And after a client's SHUTDOWN, SIGHUPs do not use up the absorbed stop request.
	sigs2 := make(chan os.Signal, 4)
	rec2 := newExitRecorder()
	trig := newShutdownTrigger()
	trig.Fire()
	awaitShutdown(sigs2, trig, rec2.exit)
	sigs2 <- syscall.SIGHUP
	sigs2 <- syscall.SIGTERM
	assert.False(t, rec2.exited(150*time.Millisecond))
	sigs2 <- syscall.SIGINT
	assert.True(t, rec2.exited(2*time.Second))
}

func TestShutdownSignalsIncludeSIGHUPUnlessItIsIgnored(t *testing.T) {
	assert.Contains(t, shutdownSignals(), os.Signal(syscall.SIGTERM))
	assert.Contains(t, shutdownSignals(), os.Signal(syscall.SIGINT))
	// Under `go test` SIGHUP is not ignored.
	assert.Contains(t, shutdownSignals(), os.Signal(syscall.SIGHUP))
}

// --- binary: the real process -------------------------------------------------------

// runningServer is a built server with persistence on, started on a fixed store.
type runningServer struct {
	cmd  *exec.Cmd
	addr string
	done chan error
}

func startPersistentServer(t *testing.T, bin, dir string) *runningServer {
	t.Helper()
	listenRe := regexp.MustCompile(`\(cache store, plain-text\) listening on (\S+)`)
	cmd := exec.Command(bin,
		"--cachestore-listen=127.0.0.1:0",
		"--listen=127.0.0.1:0",
		"--store-path="+filepath.Join(dir, "store"),
		"--key-path="+filepath.Join(dir, "keys"),
		"--save-interval=0", // nothing is on disk unless the shutdown wrote it
	)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = cmd.Stdout
	require.NoError(t, cmd.Start())
	srv := &runningServer{cmd: cmd, done: make(chan error, 1)}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	addrCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if m := listenRe.FindStringSubmatch(sc.Text()); m != nil {
				addrCh <- m[1]
			}
		}
		srv.done <- cmd.Wait()
	}()
	select {
	case srv.addr = <-addrCh:
	case <-time.After(15 * time.Second):
		t.Fatal("server never logged its listen address")
	}
	return srv
}

func (s *runningServer) send(t *testing.T, lines ...string) []string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", s.addr, 2*time.Second)
	require.NoError(t, err)
	defer func(conn net.Conn) {
		assert.NoError(t, conn.Close())
	}(conn)
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	r := bufio.NewReader(conn)
	var replies []string
	for _, l := range lines {
		_, err := conn.Write([]byte(l + "\r\n"))
		require.NoError(t, err)
		if l == "SHUTDOWN" {
			continue // no reply: the connection is dropped
		}
		reply, err := r.ReadString('\n')
		require.NoError(t, err)
		replies = append(replies, reply)
	}
	return replies
}

func (s *runningServer) waitExit(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("the server did not exit")
		return nil
	}
}

// What a closed terminal used to do: SIGHUP killed the process with nothing saved.
func TestBinarySIGHUPSavesAndExitsCleanly(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()

	srv := startPersistentServer(t, bin, dir)
	require.Equal(t, []string{okReply}, srv.send(t, "SET k v"))
	require.NoError(t, srv.cmd.Process.Signal(syscall.SIGHUP))
	require.NoError(t, srv.waitExit(t), "a graceful shutdown with a successful save exits 0")

	again := startPersistentServer(t, bin, dir)
	assert.Equal(t, []string{":1\r\n"}, again.send(t, "DBSIZE"), "what was set before the hangup was saved")
}

// P-M3: SHUTDOWN used to signal the process, so a second signal (a second client,
// or a supervisor's one stop) exited at once in the middle of the final save.
func TestBinaryShutdownThenAStopSignalStillSaves(t *testing.T) {
	bin := buildServerBinary(t)
	dir := t.TempDir()

	srv := startPersistentServer(t, bin, dir)
	require.Equal(t, []string{okReply}, srv.send(t, "SET k v"))
	srv.send(t, "SHUTDOWN")
	_ = srv.cmd.Process.Signal(syscall.SIGTERM) // may land after it has already finished
	require.NoError(t, srv.waitExit(t), "one stop request after a client's SHUTDOWN does not abort the save")

	again := startPersistentServer(t, bin, dir)
	assert.Equal(t, []string{":1\r\n"}, again.send(t, "DBSIZE"))
}
