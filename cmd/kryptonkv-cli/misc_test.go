package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

/*
 * CLI tests
 */
func TestParseFlags(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		wantSecure     bool
		wantPositional []string
	}{
		{"flag before positional", []string{"--secure", "mydb"}, true, []string{"mydb"}},
		{"no flag", []string{"mydb"}, false, []string{"mydb"}},
		// Everything after the first positional is positional, flag-shaped or not.
		{"flag after positional is a positional", []string{"mydb", "--secure"}, false, []string{"mydb", "--secure"}},
		{"dash value after positionals", []string{"db", "key", "-1"}, false, []string{"db", "key", "-1"}},
		{"double dash ends the flags", []string{"--", "--secure", "mydb"}, false, []string{"--secure", "mydb"}},
		{"flag then double dash", []string{"--secure", "--", "-x"}, true, []string{"-x"}},
		{"nothing", nil, false, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(os.Stderr)
			secure := fs.Bool("secure", false, "")

			positional, err := parseFlags(fs, tt.args)
			assert.NoError(t, err)
			assert.Equal(t, tt.wantPositional, positional)
			assert.Equal(t, tt.wantSecure, *secure)
		})
	}
}

func TestParseFlagsUnknownFlag(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(nil)
	_, err := parseFlags(fs, []string{"--nope", "mydb"})
	if !assert.Error(t, err) {
		return
	}

	// flagError must keep the failure a usage error, but let -h through so the
	// caller can print usage and exit 0.
	var ue usageError
	assert.ErrorAs(t, flagError(err), &ue)
	assert.ErrorIs(t, flagError(flag.ErrHelp), flag.ErrHelp)
}

func TestReadEntries(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		assert.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		return path
	}

	t.Run("utf8 and base64 values", func(t *testing.T) {
		path := write("good.json", `[
			{"key":"alpha","value":"one"},
			{"key":"beta","value":"AQIDBA==","encoding":"base64"},
			{"key":"gamma","value":"three","encoding":"utf8"}
		]`)

		entries, err := readEntries(path)
		if !assert.NoError(t, err) || !assert.Len(t, entries, 3) {
			return
		}
		assert.Equal(t, "alpha", entries[0].GetKey())
		assert.Equal(t, []byte("one"), entries[0].GetValue())
		assert.Equal(t, []byte{1, 2, 3, 4}, entries[1].GetValue())
		assert.Equal(t, []byte("three"), entries[2].GetValue())
	})

	t.Run("rejects bad input", func(t *testing.T) {
		cases := map[string]string{
			"empty array":    `[]`,
			"empty key":      `[{"key":"","value":"x"}]`,
			"duplicate key":  `[{"key":"a","value":"1"},{"key":"a","value":"2"}]`,
			"bad encoding":   `[{"key":"a","value":"1","encoding":"rot13"}]`,
			"bad base64":     `[{"key":"a","value":"!!!","encoding":"base64"}]`,
			"unknown field":  `[{"key":"a","valu":"1"}]`,
			"not an array":   `{"key":"a","value":"1"}`,
			"malformed json": `[{"key":`,
		}
		for name, body := range cases {
			t.Run(name, func(t *testing.T) {
				_, err := readEntries(write(name+".json", body))
				assert.Error(t, err)
			})
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := readEntries(filepath.Join(dir, "absent.json"))
		assert.Error(t, err)
	})
}

func TestApplyConfigPatchOnlyTouchesPresentFields(t *testing.T) {
	current := configResult{
		StorePath:   "/var/lib/kryptonkv",
		SecureNewDb: true,
		MetaStore:   "/var/lib/kryptonkv/meta",
		MetaFile:    "meta.db",
	}

	t.Run("empty patch is a no-op", func(t *testing.T) {
		assert.Equal(t, current, applyConfigPatch(current, configPatch{}))
	})

	t.Run("present fields overwrite, including zero values", func(t *testing.T) {
		newPath := "/srv/kryptonkv"
		secure := false
		updated := applyConfigPatch(current, configPatch{StorePath: &newPath, SecureNewDb: &secure})

		assert.Equal(t, "/srv/kryptonkv", updated.StorePath)
		assert.False(t, updated.SecureNewDb)
		// Untouched fields keep the server's values rather than being blanked.
		assert.Equal(t, current.MetaStore, updated.MetaStore)
		assert.Equal(t, current.MetaFile, updated.MetaFile)
	})
}

func TestValueRendering(t *testing.T) {
	binary := []byte{0xff, 0xfe, 0x00}

	t.Run("json result tags its encoding", func(t *testing.T) {
		text := newEntryResult("k", []byte("hello"))
		assert.Equal(t, entryResult{Key: "k", Value: "hello", Encoding: "utf8"}, text)

		bin := newEntryResult("k", binary)
		assert.Equal(t, "base64", bin.Encoding)
		assert.Equal(t, "//4A", bin.Value)
	})

	t.Run("text output stays on one line", func(t *testing.T) {
		assert.Equal(t, "hello", textValue([]byte("hello")))
		assert.Equal(t, "base64://4A", textValue(binary))
		// Tabs and newlines would break the key\tvalue line format.
		assert.Equal(t, "base64:YQli", textValue([]byte{'a', '\t', 'b'}))
		assert.Equal(t, "base64:YQpi", textValue([]byte{'a', '\n', 'b'}))
	})
}

func TestEnvOr(t *testing.T) {
	const key = "KRYPTONKV_CLI_TEST_ADDR"
	assert.Equal(t, "fallback", envOr(key, "fallback"))

	t.Setenv(key, "host:1234")
	assert.Equal(t, "host:1234", envOr(key, "fallback"))
}

func TestLookup(t *testing.T) {
	for _, c := range commands {
		found := lookup(c.name)
		if found == nil {
			t.Errorf("command %q must be resolvable", c.name)
			continue
		}
		assert.Equal(t, c.name, found.name)
		assert.NotEmpty(t, found.usage)
		assert.NotEmpty(t, found.summary)
		assert.NotNil(t, found.run)
	}
	assert.Nil(t, lookup("no-such-command"))
}

func TestKeyB64RoundTripsAKeyThatIsNotUTF8(t *testing.T) {
	entry := &kryptonkvv1.Entry{Key: "bin�", Value: []byte("v"), RawKey: []byte("bin\xff")}
	r := entryResultFor(entry)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("bin\xff")), r.KeyB64)
	assert.Empty(t, entryResultFor(&kryptonkvv1.Entry{Key: "plain", Value: []byte("v")}).KeyB64)

	// And an export containing it imports back as the exact key.
	path := filepath.Join(t.TempDir(), "in.json")
	body := `[{"key":"bin�","key_b64":"` + r.KeyB64 + `","value":"v"},{"key":"plain","value":"p"}]`
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	entries, err := readEntries(path)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, []byte("bin\xff"), entries[0].GetRawKey())
	assert.True(t, utf8.ValidString(entries[0].GetKey()), "the string field stays valid UTF-8")
	assert.Empty(t, entries[1].GetRawKey())

	bad := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte(`[{"key":"x","key_b64":"!!!","value":"v"}]`), 0o600))
	_, err = readEntries(bad)
	assert.Error(t, err)
}

/*
 * hardening tests
 */
func TestEscapeText(t *testing.T) {
	cases := []struct {
		name, in, keep, want string
	}{
		{"plain text untouched", "hello, wörld ✓", "", "hello, wörld ✓"},
		{"empty", "", "", ""},
		{"ESC sequence", "\x1b[2J\x1b]0;pwned\x07", "", `\x1b[2J\x1b]0;pwned\x07`},
		{"carriage return and backspace", "ok\rEVIL\b\b", "", `ok\x0dEVIL\x08\x08`},
		{"DEL and NUL", "a\x7fb\x00c", "", `a\x7fb\x00c`},
		{"C1 control (8-bit CSI)", "a\u009bb", "", `a\x9bb`},
		{"bidi override", "evil\u202egnp.exe", "", "evil\\u202egnp.exe"},
		{"line separator", "a\u2028b", "", "a\\u2028b"},
		{"invalid utf-8", "a\xffb\xc3", "", `a\xffb\xc3`},
		{"newline escaped by default", "a\nb\tc", "", `a\x0ab\x09c`},
		{"keep newline and tab", "a\nb\tc\x1bd", "\n\t", "a\nb\tc" + `\x1b` + "d"},
		{"literal U+FFFD is not invalid", "a�b", "", "a�b"},
		{"astral format char", "a\U000e0001b", "", `a\U000e0001b`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, escapeText(c.in, c.keep))
		})
	}
}

func TestEscapedOutputContainsNoControlCharacters(t *testing.T) {
	for b := 0; b < 256; b++ {
		out := escapeText(string([]byte{'x', byte(b), 'y'}), "")
		for _, r := range out {
			assert.False(t, needsEscape(r), "byte %#x leaked %U", b, r)
		}
	}
}

func TestTextValueTagsAnythingEscapable(t *testing.T) {
	assert.Equal(t, "plain", textValue([]byte("plain")))
	assert.True(t, strings.HasPrefix(textValue([]byte("\x1b[31mred")), "base64:"), "an ESC must never be printed raw in line output")
	assert.True(t, strings.HasPrefix(textValue([]byte("a‮b")), "base64:"))
	assert.True(t, strings.HasPrefix(textValue([]byte("tab\there")), "base64:"))
}

// stubClient serves canned replies for the two calls the output tests make.
type stubClient struct {
	kryptonkvv1.KryptonKVClient
	value []byte
	names []string
}

func (s stubClient) GetEntry(context.Context, *kryptonkvv1.GetEntryRequest, ...grpc.CallOption) (*kryptonkvv1.GetEntryResponse, error) {
	return &kryptonkvv1.GetEntryResponse{Value: s.value}, nil
}

func (s stubClient) ListDatabases(context.Context, *kryptonkvv1.ListDatabasesRequest, ...grpc.CallOption) (*kryptonkvv1.ListDatabasesResponse, error) {
	return &kryptonkvv1.ListDatabasesResponse{Names: s.names}, nil
}

func (s stubClient) BatchInsert(_ context.Context, in *kryptonkvv1.BatchInsertRequest, _ ...grpc.CallOption) (*kryptonkvv1.BatchInsertResponse, error) {
	return &kryptonkvv1.BatchInsertResponse{Count: int32(len(in.GetEntries()))}, nil
}

func (s stubClient) InsertEntry(context.Context, *kryptonkvv1.InsertEntryRequest, ...grpc.CallOption) (*kryptonkvv1.InsertEntryResponse, error) {
	return &kryptonkvv1.InsertEntryResponse{}, nil
}

func (s stubClient) UpdateEntry(context.Context, *kryptonkvv1.UpdateEntryRequest, ...grpc.CallOption) (*kryptonkvv1.UpdateEntryResponse, error) {
	return &kryptonkvv1.UpdateEntryResponse{}, nil
}

func (s stubClient) RemoveEntry(context.Context, *kryptonkvv1.RemoveEntryRequest, ...grpc.CallOption) (*kryptonkvv1.RemoveEntryResponse, error) {
	return &kryptonkvv1.RemoveEntryResponse{}, nil
}

func (s stubClient) CreateDatabase(context.Context, *kryptonkvv1.CreateDatabaseRequest, ...grpc.CallOption) (*kryptonkvv1.CreateDatabaseResponse, error) {
	return &kryptonkvv1.CreateDatabaseResponse{}, nil
}

func TestGetEscapesOnlyOnATerminal(t *testing.T) {
	hostile := []byte("hi\x1b]0;owned\x07\x1b[2Jbye\nline2")

	var piped bytes.Buffer
	require.NoError(t, cmdGet(&env{client: stubClient{value: hostile}, out: &piped, timeout: 5e9}, []string{"db", "k"}))
	assert.Equal(t, string(hostile)+"\n", piped.String(), "a pipe or file receives the value verbatim")

	var term bytes.Buffer
	require.NoError(t, cmdGet(&env{client: stubClient{value: hostile}, out: &term, tty: true, timeout: 5e9}, []string{"db", "k"}))
	assert.NotContains(t, term.String(), "\x1b")
	assert.NotContains(t, term.String(), "\x07")
	assert.Contains(t, term.String(), `\x1b]0;owned\x07\x1b[2Jbye`)
	assert.Contains(t, term.String(), "\nline2", "newlines in a value are kept")
}

func TestListDatabasesEscapesNames(t *testing.T) {
	var out bytes.Buffer
	e := &env{client: stubClient{names: []string{"ok", "bad\x1b[2Jname"}}, out: &out, timeout: 5e9}
	require.NoError(t, cmdDb(e, []string{"list"}))
	assert.NotContains(t, out.String(), "\x1b")
	assert.Contains(t, out.String(), `bad\x1b[2Jname`)
}

func TestPrintConfigEscapesValues(t *testing.T) {
	var out bytes.Buffer
	printConfig(&out, configResult{StorePath: "/data\x1b[31m", MetaStore: "a\rb", MetaFile: "f‮"})
	assert.NotContains(t, out.String(), "\x1b")
	assert.NotContains(t, out.String(), "\r")
	assert.NotContains(t, out.String(), "‮")
}

// --- run(): secrets and warnings ---------------------------------------------

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestHelpDoesNotEchoCredentialsFromTheEnvironment(t *testing.T) {
	t.Setenv(passwordEnvVar, "hunter2secret")
	t.Setenv(usernameEnvVar, "svc-account-name")

	_, out, errOut := runCLI(t, "-h")
	assert.NotContains(t, out+errOut, "hunter2secret")
	assert.NotContains(t, out+errOut, "svc-account-name")
	assert.Contains(t, errOut, "-password", "the flag itself is still documented")
}

func TestEnvPasswordIsStillUsed(t *testing.T) {
	t.Setenv(passwordEnvVar, "from-env")
	// An unreachable remote address: nothing is listening, but the warning
	// (printed before any dialling) shows the env password was picked up.
	_, _, errOut := runCLI(t, "--addr", "192.0.2.1:50051", "--timeout", "100ms", "ping")
	assert.Contains(t, errOut, "warning: sending credentials to 192.0.2.1:50051 over an unencrypted connection")
	assert.NotContains(t, errOut, "from-env", "the warning must not repeat the password")
}

func TestPlaintextCredentialWarning(t *testing.T) {
	warn := "over an unencrypted connection"

	_, _, errOut := runCLI(t, "--password", "x", "--addr", "192.0.2.1:50051", "--timeout", "100ms", "ping")
	assert.Contains(t, errOut, warn, "a password to a remote host in the clear")

	for _, addr := range []string{"127.0.0.1:50051", "localhost:50051", "[::1]:50051", "localhost"} {
		_, _, errOut = runCLI(t, "--password", "x", "--addr", addr, "--timeout", "100ms", "ping")
		assert.NotContains(t, errOut, warn, "loopback does not cross a network: %s", addr)
	}

	_, _, errOut = runCLI(t, "--password", "x", "--tls", "--addr", "192.0.2.1:50051", "--timeout", "100ms", "ping")
	assert.NotContains(t, errOut, warn, "TLS encrypts it")

	_, _, errOut = runCLI(t, "--addr", "192.0.2.1:50051", "--timeout", "100ms", "ping")
	assert.NotContains(t, errOut, warn, "nothing to warn about without a password")
}

func TestSkipVerifyWarning(t *testing.T) {
	_, _, errOut := runCLI(t, "--tls-skip-verify", "--addr", "127.0.0.1:1", "--timeout", "100ms", "ping")
	assert.Contains(t, errOut, "--tls-skip-verify")
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"localhost:50051": true, "127.0.0.1:1": true, "127.1.2.3:1": true, "[::1]:1": true, "::1": true, "localhost": true,
		"10.0.0.5:50051": false, "example.com:50051": false, "[2001:db8::1]:1": false, "0.0.0.0:1": false, "": false,
	} {
		assert.Equal(t, want, isLoopbackAddr(addr), addr)
	}
}

// --- --json on a terminal ------------------------------------------------------

// hostileValue carries what encoding/json writes out raw: DEL, a C1 control
// (U+009B is an 8-bit CSI), a bidi override, a zero-width space and a tag
// character above the BMP — alongside things it does escape itself.
const hostileValue = "a\x7fb\u009b31mc‮def​g\U000E0001h\x1b[2Ji\r\nj k"

func TestJSONOnATerminalEscapesWhatEncodingJSONLeavesRaw(t *testing.T) {
	var buf bytes.Buffer
	e := &env{out: &buf, jsonOut: true, tty: true}
	require.NoError(t, e.writeJSON(newEntryResult("k\u009b", []byte(hostileValue))))

	for _, r := range buf.String() {
		if r != '\n' {
			assert.False(t, needsEscape(r), "terminal output contains the raw character %U", r)
		}
	}
	assert.NotContains(t, buf.String(), "\x1b")
	assert.NotContains(t, buf.String(), "\x7f")

	// Escaping must not change the data: the document parses back to the same value.
	var got entryResult
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	assert.Equal(t, hostileValue, got.Value)
	assert.Equal(t, "k\u009b", got.Key)
}

func TestJSONLinesOnATerminalAreEscapedToo(t *testing.T) {
	var buf bytes.Buffer
	e := &env{out: &buf, jsonOut: true, tty: true}
	require.NoError(t, e.writeJSONLine(newEntryResult("a", []byte(hostileValue))))
	require.NoError(t, e.writeJSONLine(newEntryResult("b", []byte("plain"))))

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	require.Len(t, lines, 2, "one object per line must survive")
	for _, line := range lines {
		for _, r := range line {
			assert.False(t, needsEscape(r), "raw %U in %q", r, line)
		}
		var got entryResult
		require.NoError(t, json.Unmarshal([]byte(line), &got))
	}
}

func TestJSONToAPipeIsLeftAsEncoded(t *testing.T) {
	var buf bytes.Buffer
	e := &env{out: &buf, jsonOut: true, tty: false}
	require.NoError(t, e.writeJSON(newEntryResult("k", []byte("a\x7fb\u009bc"))))
	assert.Contains(t, buf.String(), "\x7f", "a consumer reading a pipe gets the encoder's output unchanged")
	var got entryResult
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	assert.Equal(t, "a\x7fb\u009bc", got.Value)
}

func TestEscapeJSONForTerminalLeavesOrdinaryJSONAlone(t *testing.T) {
	in := []byte("{\n  \"k\": \"héllo wörld \U0001F600 日本語\"\n}\n")
	assert.Equal(t, in, escapeJSONForTerminal(in))
	assert.Equal(t, `"\u009b"`, string(escapeJSONForTerminal([]byte("\"\u009b\""))))
	assert.Equal(t, `"\udb40\udc01"`, string(escapeJSONForTerminal([]byte("\"\U000E0001\""))), "above the BMP: a surrogate pair")
}

func TestVersionFlagNeedsNoServerAndNoCommand(t *testing.T) {
	code, out, errOut := runCLI(t, "--version")
	assert.Equal(t, exitOK, code, errOut)
	assert.Regexp(t, `^kryptonkv-cli \S+ \(.*go1\.`, out)
	assert.Empty(t, errOut)
}

// --- what the user typed is escaped when it is printed back ---

// put, update, rm and db create confirm with the names they were given, and those come from
// the command line, which a script fills from whatever it was handed.
func TestSuccessMessagesEscapeWhatWasTypedOnTheCommandLine(t *testing.T) {
	const db, key, name = "db\x1b[31m", "k\x1b]0;owned\x07", "n\x1b[2J"
	cases := map[string]func(e *env) error{
		"put":       func(e *env) error { return cmdPut(e, []string{db, key, "v"}) },
		"update":    func(e *env) error { return cmdUpdate(e, []string{db, key, "v"}) },
		"rm":        func(e *env) error { return cmdRemove(e, []string{db, key}) },
		"db create": func(e *env) error { return cmdDb(e, []string{"create", name}) },
		"batch-insert": func(e *env) error {
			file := filepath.Join(t.TempDir(), "entries.json")
			require.NoError(t, os.WriteFile(file, []byte(`[{"key":"a","value":"b"}]`), 0o600))
			return cmdBatchInsert(e, []string{"--file", file, db})
		},
	}
	for cmd, run := range cases {
		t.Run(cmd, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, run(&env{client: stubClient{}, out: &out, timeout: 5e9}))
			assert.NotContains(t, out.String(), "\x1b")
			assert.NotContains(t, out.String(), "\x07")
			assert.Contains(t, out.String(), `\x1b[`, "and it is still readable")
		})
	}
}

// The text of a usage error can hold what was typed: an unknown flag, for one.
func TestUsageErrorsEscapeWhatWasTyped(t *testing.T) {
	code, _, errOut := runCLI(t, "put", "--no-such\x1b[2Jflag", "db", "k", "v")

	assert.Equal(t, exitUsage, code)
	assert.NotContains(t, errOut, "\x1b")
	assert.Contains(t, errOut, `no-such\x1b[2Jflag`)
}

// The flag package quotes an argument it cannot parse as it was typed, and its output went
// to the terminal as it was.
func TestAnUnknownGlobalFlagIsEscapedInTheErrorTheFlagPackagePrints(t *testing.T) {
	code, _, errOut := runCLI(t, "--no-such\x1b[2Jflag", "db", "list")

	assert.Equal(t, exitUsage, code)
	assert.NotContains(t, errOut, "\x1b")
	assert.Contains(t, errOut, `no-such\x1b[2Jflag`)
	assert.Contains(t, errOut, "\n", "the layout of the message is kept")
}

/*
 * input tests
 */
func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "in")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// withStdin makes os.Stdin read content for the duration of the test.
func withStdin(t *testing.T, content string) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	go func() {
		_, _ = w.WriteString(content)
		_ = w.Close()
	}()
	prev := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = prev; _ = r.Close() })
}

func withMaxInput(t *testing.T, n int64) {
	t.Helper()
	prev := maxInputBytes
	maxInputBytes = n
	t.Cleanup(func() { maxInputBytes = prev })
}

// --- JSON input -------------------------------------------------------------------

func TestDecodeJSONFileRejectsDataAfterTheFirstValue(t *testing.T) {
	var in []entryInput

	require.NoError(t, decodeJSONFile(writeTemp(t, `[{"key":"a","value":"1"}]`+"\n \n"), &in), "trailing whitespace is fine")

	for name, content := range map[string]string{
		"a second array":  `[{"key":"a","value":"1"}] [{"key":"b","value":"2"}]`,
		"stray text":      `[{"key":"a","value":"1"}] oops`,
		"a second object": `[{"key":"a","value":"1"}]{"key":"b"}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := decodeJSONFile(writeTemp(t, content), &in)
			assert.ErrorContains(t, err, "unexpected data after the first JSON value")
		})
	}
}

// --- how much is read ----------------------------------------------------------------

func TestReadInputIsCapped(t *testing.T) {
	withMaxInput(t, 10)

	got, err := readInput(writeTemp(t, "0123456789"))
	require.NoError(t, err)
	assert.Equal(t, "0123456789", string(got), "exactly the cap is accepted")

	_, err = readInput(writeTemp(t, "0123456789A"))
	assert.ErrorContains(t, err, "larger than 10 bytes")

	withStdin(t, "0123456789A")
	_, err = readInput("-")
	assert.ErrorContains(t, err, "stdin is larger than 10 bytes")

	withStdin(t, "short")
	got, err = readInput("-")
	require.NoError(t, err)
	assert.Equal(t, "short", string(got))
}

func TestBatchInsertFileIsCapped(t *testing.T) {
	withMaxInput(t, 20)
	_, err := readEntries(writeTemp(t, `[{"key":"a","value":"`+string(bytes.Repeat([]byte("x"), 40))+`"}]`))
	assert.ErrorContains(t, err, "larger than")
}

// --- put / update take the value from a file or stdin --------------------------------

type recordingClient struct {
	kryptonkvv1.KryptonKVClient
	inserted []*kryptonkvv1.InsertEntryRequest
	updates  []*kryptonkvv1.UpdateEntryRequest
	value    []byte
}

func (r *recordingClient) InsertEntry(_ context.Context, in *kryptonkvv1.InsertEntryRequest, _ ...grpc.CallOption) (*kryptonkvv1.InsertEntryResponse, error) {
	r.inserted = append(r.inserted, in)
	return &kryptonkvv1.InsertEntryResponse{}, nil
}

func (r *recordingClient) UpdateEntry(_ context.Context, in *kryptonkvv1.UpdateEntryRequest, _ ...grpc.CallOption) (*kryptonkvv1.UpdateEntryResponse, error) {
	r.updates = append(r.updates, in)
	return &kryptonkvv1.UpdateEntryResponse{}, nil
}

func (r *recordingClient) GetEntry(context.Context, *kryptonkvv1.GetEntryRequest, ...grpc.CallOption) (*kryptonkvv1.GetEntryResponse, error) {
	return &kryptonkvv1.GetEntryResponse{Value: r.value}, nil
}

func TestPutAndUpdateReadTheValueFromAFileOrStdin(t *testing.T) {
	secret := "s3cret with spaces\nand a newline\n"
	rc := &recordingClient{}
	e := &env{client: rc, out: &bytes.Buffer{}, timeout: 5 * time.Second}

	require.NoError(t, cmdPut(e, []string{"--value-file", writeTemp(t, secret), "db", "k"}))
	require.Len(t, rc.inserted, 1)
	assert.Equal(t, secret, string(rc.inserted[0].GetValue()), "the bytes as they are, trailing newline included")
	assert.Equal(t, "k", rc.inserted[0].GetKey())

	withStdin(t, "from stdin")
	require.NoError(t, cmdUpdate(e, []string{"--value-file", "-", "db", "k"}))
	require.Len(t, rc.updates, 1)
	assert.Equal(t, "from stdin", string(rc.updates[0].GetValue()), "flags may come before the positionals")

	// The ordinary form is unchanged.
	require.NoError(t, cmdPut(e, []string{"db", "k2", "inline"}))
	assert.Equal(t, "inline", string(rc.inserted[1].GetValue()))
}

func TestPutValueSourcesAreExclusive(t *testing.T) {
	rc := &recordingClient{}
	e := &env{client: rc, out: &bytes.Buffer{}, timeout: 5 * time.Second}

	for name, args := range map[string][]string{
		"both":           {"--value-file", writeTemp(t, "x"), "db", "k", "inline"},
		"neither":        {"db", "k"},
		"extra argument": {"db", "k", "a", "b"},
		"missing file":   {"--value-file", filepath.Join(t.TempDir(), "nope"), "db", "k"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, cmdPut(e, args))
		})
	}
	assert.Empty(t, rc.inserted, "nothing was sent")

	err := cmdPut(e, []string{"--value-file", writeTemp(t, "x"), "db", "k", "inline"})
	var ue usageError
	assert.ErrorAs(t, err, &ue, "the two-sources mistake is a usage error")
}

// --- get --raw / --escape ---------------------------------------------------------------

func TestGetRawAndEscapeAreExplicit(t *testing.T) {
	hostile := []byte("a\x1b[2Jb\x00c")

	run := func(tty bool, args ...string) (string, error) {
		var out bytes.Buffer
		err := cmdGet(&env{client: &recordingClient{value: hostile}, out: &out, tty: tty, timeout: 5 * time.Second}, args)
		return out.String(), err
	}

	got, err := run(true, "--raw", "db", "k")
	require.NoError(t, err)
	assert.Equal(t, string(hostile), got, "--raw is the exact bytes, even to a terminal, with no newline added")

	got, err = run(false, "--escape", "db", "k")
	require.NoError(t, err)
	assert.Equal(t, `a\x1b[2Jb\x00c`+"\n", got, "--escape protects a pipe that ends up on a screen")

	got, err = run(false, "db", "k")
	require.NoError(t, err)
	assert.Equal(t, string(hostile)+"\n", got, "the default is as it was")

	_, err = run(false, "--raw", "--escape", "db", "k")
	var ue usageError
	assert.ErrorAs(t, err, &ue)
}

// --- --timeout 0 -----------------------------------------------------------------------

func TestTimeoutZeroMeansNoTimeout(t *testing.T) {
	ctx, cancel := (&env{timeout: 0}).ctx()
	defer cancel()
	_, hasDeadline := ctx.Deadline()
	assert.False(t, hasDeadline, "every RPC used to fail at once with --timeout 0")
	assert.NoError(t, ctx.Err())

	ctx2, cancel2 := (&env{timeout: time.Minute}).ctx()
	defer cancel2()
	_, hasDeadline = ctx2.Deadline()
	assert.True(t, hasDeadline)
}

func TestNegativeTimeoutIsAUsageError(t *testing.T) {
	code, _, errOut := runCLI(t, "--timeout", "-5s", "ping")
	assert.Equal(t, exitUsage, code)
	assert.Contains(t, errOut, "must not be negative")
}

// --- a value cannot become a flag ---------------------------------

func TestAValueStartingWithDashIsStoredNotParsed(t *testing.T) {
	victim := writeTemp(t, "contents of a file the caller can read")
	rc := &recordingClient{}
	e := &env{client: rc, out: &bytes.Buffer{}, timeout: 5 * time.Second}

	for _, value := range []string{"-1", "--value-file=" + victim, "--value-file", "-"} {
		require.NoError(t, cmdPut(e, []string{"db", "k", value}), value)
		assert.Equal(t, value, string(rc.inserted[len(rc.inserted)-1].GetValue()), "stored as typed, no file read")
	}

	// "--" lets the first argument itself start with a dash.
	require.NoError(t, cmdPut(e, []string{"--", "-db", "k", "v"}))
	assert.Equal(t, "-db", rc.inserted[len(rc.inserted)-1].GetDbName())
}

func TestATrailingFlagIsAnErrorNotSilentlyIgnored(t *testing.T) {
	rc := &recordingClient{}
	e := &env{client: rc, out: &bytes.Buffer{}, timeout: 5 * time.Second}
	var ue usageError
	assert.ErrorAs(t, cmdDb(e, []string{"create", "mydb", "--secure"}), &ue, "would otherwise have made an unencrypted database")
	assert.ErrorAs(t, cmdPut(e, []string{"db", "k", "--value-file", writeTemp(t, "x")}), &ue)
}

/*
 * secret file tests
 */
// --- credentials can come from a mounted secret file -------------------

func TestSecretFromEnvReadsTheVariableThenTheFile(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	file := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(file, []byte("from-file\n"), 0o600))

	t.Setenv(name, "")
	t.Setenv(name+"_FILE", "")
	got, err := secretFromEnv(name)
	require.NoError(t, err)
	assert.Empty(t, got, "neither set means no credential")

	t.Setenv(name+"_FILE", file)
	got, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "from-file", got, "a trailing newline is not part of the secret")

	t.Setenv(name, "from-env")
	got, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "from-env", got, "the variable itself wins over the file")
}

func TestSecretFromEnvRefusesAFileThatCannotSupplyTheSecret(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	t.Setenv(name, "")

	t.Setenv(name+"_FILE", filepath.Join(t.TempDir(), "missing"))
	_, err := secretFromEnv(name)
	assert.Error(t, err)

	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, []byte(" \n\t"), 0o600))
	t.Setenv(name+"_FILE", empty)
	_, err = secretFromEnv(name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty", "an unpopulated secrets mount must stop the start, not drop authentication")
}

// The servers warn about a credentials file anyone can read; the CLI did not.
func TestSecretFromEnvWarnsAboutAPasswordFileOthersCanRead(t *testing.T) {
	const name = "KRYPTONKV_TEST_SECRET"
	t.Setenv(name, "")
	file := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(file, []byte("pw\n"), 0o644))
	require.NoError(t, os.Chmod(file, 0o644)) // not narrowed by the umask
	t.Setenv(name+"_FILE", file)

	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	got, err := secretFromEnv(name)
	require.NoError(t, err)
	assert.Equal(t, "pw", got, "it is still read: a warning, not a refusal")
	assert.Contains(t, logs.String(), "WARNING")
	assert.Contains(t, logs.String(), name+"_FILE")

	logs.Reset()
	require.NoError(t, os.Chmod(file, 0o600))
	_, err = secretFromEnv(name)
	require.NoError(t, err)
	assert.NotContains(t, logs.String(), "WARNING", "a file only its owner can read is not remarked on")
}

// --- the client's TLS key file is checked like the other credentials ---

// writeKeyPair writes a self-signed certificate and its key into dir, the key with keyMode.
func writeKeyPair(t *testing.T, dir string, keyMode os.FileMode) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cli-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certFile, keyFile = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), keyMode))
	require.NoError(t, os.Chmod(keyFile, keyMode)) // WriteFile's mode is cut by the umask
	return certFile, keyFile
}

func TestAClientKeyFileThatOtherUsersCanReadIsWarnedAbout(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Chmod(dir, 0o755))
	cases := map[string]struct {
		mode os.FileMode
		warn bool
	}{
		"readable by everyone, in a directory anyone can enter": {0o644, true},
		"writable by others": {0o666, true},
		"owner only":         {0o600, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			certFile, keyFile := writeKeyPair(t, dir, tc.mode)
			var logs strings.Builder
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			_, err := dialOptions{tls: true, certFile: certFile, keyFile: keyFile}.credentials()

			require.NoError(t, err, "the key still loads: this is a warning")
			if tc.warn {
				assert.Contains(t, logs.String(), "--tls-key-file "+keyFile)
				assert.Contains(t, logs.String(), "users other than its owner")
			} else {
				assert.Empty(t, logs.String())
			}
		})
	}
}
