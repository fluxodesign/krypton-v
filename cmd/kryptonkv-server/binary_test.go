package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func buildServerBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kryptonkv-server")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	require.NoError(t, err, string(out))
	return bin
}

// TestBinaryHelpDoesNotEchoCredentialsFromTheEnvironment: a flag's default is
// printed by -h, so a credential flag defaulting to its env var would print
// the secret.
func TestBinaryHelpDoesNotEchoCredentialsFromTheEnvironment(t *testing.T) {
	bin := buildServerBinary(t)

	cmd := exec.Command(bin, "-h")
	cmd.Env = append(os.Environ(),
		requirePassEnvVar+"=requirepass-secret-value",
		masterAuthEnvVar+"=masterauth-secret-value",
		masterAuthUsernameEnvVar+"=masterauth-user-value",
	)
	out, _ := cmd.CombinedOutput() // -h exits non-zero; only the text matters

	for _, f := range []string{"-requirepass", "-masterauth", "-masterauth-username"} {
		assert.Contains(t, string(out), f, "the flag is still documented")
	}
	for _, secret := range []string{"requirepass-secret-value", "masterauth-secret-value", "masterauth-user-value"} {
		assert.NotContains(t, string(out), secret)
	}
}

// TestBinaryAppliesRequirepassFromTheEnvironment proves the env var still
// takes effect now that it is applied after flag parsing rather than as the
// flag's default, and that an explicit flag still wins over it.
func TestBinaryAppliesRequirepassFromTheEnvironment(t *testing.T) {
	bin := buildServerBinary(t)
	listenRe := regexp.MustCompile(`\(cache store, plain-text\) listening on (\S+)`)

	start := func(t *testing.T, env string, extra ...string) string {
		t.Helper()
		dir := t.TempDir()
		cmd := exec.Command(bin, append([]string{
			"--cachestore-listen=127.0.0.1:0",
			"--listen=127.0.0.1:0",
			"--store-path=" + filepath.Join(dir, "store"),
			"--key-path=" + filepath.Join(dir, "keys"),
			"--save-interval=1h",
		}, extra...)...)
		cmd.Env = append(os.Environ(), env)
		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		cmd.Stderr = cmd.Stdout
		require.NoError(t, cmd.Start())
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

		addrCh := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(stdout)
			for sc.Scan() {
				if m := listenRe.FindStringSubmatch(sc.Text()); m != nil {
					addrCh <- m[1]
				}
			}
		}()
		select {
		case addr := <-addrCh:
			return addr
		case <-time.After(10 * time.Second):
			t.Fatal("server never logged its listen address")
			return ""
		}
	}

	roundTrip := func(t *testing.T, addr string, lines ...string) []string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		require.NoError(t, err)
		defer func(conn net.Conn) {
			assert.NoError(t, conn.Close())
			if err != nil {

			}
		}(conn)
		require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
		r := bufio.NewReader(conn)
		var replies []string
		for _, l := range lines {
			_, err := conn.Write([]byte(l + "\r\n"))
			require.NoError(t, err)
			reply, err := r.ReadString('\n')
			require.NoError(t, err)
			replies = append(replies, reply)
		}
		return replies
	}

	t.Run("env var is the password", func(t *testing.T) {
		addr := start(t, requirePassEnvVar+"=from-env-pw")
		got := roundTrip(t, addr, "PING", "AUTH wrong", "AUTH from-env-pw", "PING")
		assert.Equal(t, errNoAuth, got[0])
		assert.Equal(t, "-ERR invalid password\r\n", got[1])
		assert.Equal(t, okReply, got[2])
		assert.Equal(t, pongReply, got[3])
	})

	t.Run("a _FILE variable supplies the password (a Docker or Kubernetes secret)", func(t *testing.T) {
		secret := filepath.Join(t.TempDir(), "requirepass")
		require.NoError(t, os.WriteFile(secret, []byte("from-file-pw\n"), 0o600))
		addr := start(t, requirePassEnvVar+"_FILE="+secret)
		got := roundTrip(t, addr, "PING", "AUTH from-file-pw", "PING")
		assert.Equal(t, errNoAuth, got[0], "authentication is required")
		assert.Equal(t, okReply, got[1], "with the file's contents, newline trimmed")
		assert.Equal(t, pongReply, got[2])
	})

	t.Run("explicit flag overrides the env var", func(t *testing.T) {
		addr := start(t, requirePassEnvVar+"=from-env-pw", "--requirepass=from-flag-pw")
		got := roundTrip(t, addr, "AUTH from-env-pw", "AUTH from-flag-pw")
		assert.Equal(t, "-ERR invalid password\r\n", got[0])
		assert.Equal(t, okReply, got[1])
	})
}

func TestBinaryVersionFlag(t *testing.T) {
	bin := buildServerBinary(t)
	out, err := exec.Command(bin, "--version").CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Regexp(t, `^kryptonkv-server \S+ \(.*go1\.`, string(out))
}

func TestBinaryRefusesToStartWithAnEmptyPasswordFile(t *testing.T) {
	bin := buildServerBinary(t)
	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	cmd := exec.Command(bin, "--cachestore-listen=127.0.0.1:0", "--listen=127.0.0.1:0", "--store-path="+filepath.Join(t.TempDir(), "store"))
	cmd.Env = append(os.Environ(), requirePassEnvVar+"_FILE="+empty)
	out, err := cmd.CombinedOutput()
	require.Error(t, err, "it must not run unauthenticated because a secrets mount was empty")
	assert.Contains(t, string(out), "is empty")
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func(l net.Listener) {
		assert.NoError(t, l.Close())
	}(l)
	return l.Addr().String()
}

func serverArgs(t *testing.T, grpcAddr string, extra ...string) []string {
	dir := t.TempDir()
	return append([]string{
		"--cachestore-listen=127.0.0.1:0",
		"--listen=" + grpcAddr,
		"--store-path=" + filepath.Join(dir, "store"),
		"--key-path=" + filepath.Join(dir, "keys"),
	}, extra...)
}

// Review round 4, R4-5: these used to panic in time.NewTicker once the listeners
// were bound, with a goroutine trace and exit status 2.
func TestBinaryIntervalFlagsAreValidatedAtStartup(t *testing.T) {
	bin := buildServerBinary(t)

	for _, flagArg := range []string{"--active-expire-interval=0", "--active-expire-interval=-1s", "--save-interval=-1s", "--final-save-timeout=-1s"} {
		out, err := exec.Command(bin, serverArgs(t, freeAddr(t), flagArg)...).CombinedOutput()
		require.Error(t, err, flagArg)
		assert.Contains(t, string(out), "invalid --", flagArg)
		assert.NotContains(t, string(out), "goroutine", "a clean refusal, not a panic: %s", flagArg)
	}

	// --save-interval=0 is "off", and the server runs.
	cmd := exec.Command(bin, serverArgs(t, freeAddr(t), "--save-interval=0")...)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = cmd.Stdout
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	listening := make(chan struct{}, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if regexp.MustCompile(`\(cache store, plain-text\) listening`).MatchString(sc.Text()) {
				listening <- struct{}{}
			}
		}
	}()
	select {
	case <-listening:
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not start with --save-interval=0")
	}
	time.Sleep(300 * time.Millisecond) // the ticker goroutines would have panicked by now
	require.NoError(t, cmd.Process.Signal(syscall.Signal(0)), "still running")
}

// A second signal was swallowed, so a shutdown stuck in the gRPC drain could only be ended with SIGKILL.
func TestBinaryASecondSignalEndsAShutdownThatIsStuck(t *testing.T) {
	bin := buildServerBinary(t)
	grpcAddr := freeAddr(t)
	cmd := exec.Command(bin, serverArgs(t, grpcAddr, "--grpc-send-timeout=1h")...)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	// A call that does not end, so the graceful drain waits on it for up to
	// drainTimeout: a GetAll the client never reads, which the server is left blocked
	// in sending (--grpc-send-timeout is long, or it would end it). A health Watch
	// used to do, but shutdown ends those now (R7-L4).
	var conn *grpc.ClientConn
	require.Eventually(t, func() bool {
		var err error
		conn, err = grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
		return err == nil
	}, 15*time.Second, 100*time.Millisecond, "the server never answered")
	defer func(conn *grpc.ClientConn) {
		assert.NoError(t, conn.Close())
	}(conn)
	kv := kryptonkvv1.NewKryptonKVClient(conn)
	setupCtx, cancelSetup := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelSetup()
	_, err := kv.CreateDatabase(setupCtx, &kryptonkvv1.CreateDatabaseRequest{DbName: "stuck", Secure: true})
	require.NoError(t, err)
	big := make([]byte, 1<<20)
	for i := range 24 {
		_, err := kv.InsertEntry(setupCtx, &kryptonkvv1.InsertEntryRequest{DbName: "stuck", Key: fmt.Sprintf("k%02d", i), Value: big})
		require.NoError(t, err)
	}
	streamCtx, cancelStream := context.WithCancel(context.Background())
	defer cancelStream()
	_, err = kv.GetAll(streamCtx, &kryptonkvv1.GetAllRequest{DbName: "stuck"}) // opened, never read
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond) // for the server to fill the stream's window and block

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-exited:
		t.Fatal("the shutdown finished with a call still open; the test cannot show what it means to")
	case <-time.After(700 * time.Millisecond):
	}
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	select {
	case err := <-exited:
		require.Error(t, err, "exits non-zero")
	case <-time.After(5 * time.Second):
		t.Fatal("a second signal did not end the shutdown")
	}
}
