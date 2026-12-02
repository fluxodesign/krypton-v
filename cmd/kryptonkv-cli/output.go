package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
)

// Result types are hand-mapped rather than protojson-marshalled so the JSON
// field names stay stable and script-friendly regardless of the wire format.

// okResult is the shape for commands that either succeed or fail.
type okResult struct {
	OK bool `json:"ok"`
}

type databasesResult struct {
	Databases []string `json:"databases"`
}

type countResult struct {
	OK    bool  `json:"ok"`
	Count int32 `json:"count"`
}

type pingResult struct {
	OK      bool   `json:"ok"`
	Latency string `json:"latency"`
}

// entryResult reports a value as text when it is valid UTF-8 and as base64
// otherwise; encoding says which, so a consumer never has to guess.
type entryResult struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Encoding string `json:"encoding"`
	// KeyB64 is the exact key, base64, for a key that is not valid UTF-8 (Key then
	// holds it with invalid bytes replaced, for display). `batch-insert` reads it
	// back, so an export of such a database imports unchanged.
	KeyB64 string `json:"key_b64,omitempty"`
}

// entryResultFor is newEntryResult for an Entry as GetAll sent it.
func entryResultFor(entry *kryptonkvv1.Entry) entryResult {
	r := newEntryResult(entry.GetKey(), entry.GetValue())
	if raw := entry.GetRawKey(); len(raw) > 0 {
		r.KeyB64 = base64.StdEncoding.EncodeToString(raw)
	}
	return r
}

func newEntryResult(key string, value []byte) entryResult {
	if utf8.Valid(value) {
		return entryResult{Key: key, Value: string(value), Encoding: "utf8"}
	}
	return entryResult{Key: key, Value: base64.StdEncoding.EncodeToString(value), Encoding: "base64"}
}

// emit writes v as JSON under --json, otherwise delegates to text for the
// human-readable form.
func (e *env) emit(v any, text func(w io.Writer)) error {
	if e.jsonOut {
		return e.writeJSON(v)
	}
	text(e.out)
	return nil
}

func (e *env) writeJSON(v any) error {
	return e.encodeJSON(v, "  ")
}

// encodeJSON writes v as one JSON document. On a terminal the result is passed
// through escapeJSONForTerminal first.
func (e *env) encodeJSON(v any, indent string) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if indent != "" {
		enc.SetIndent("", indent)
	}
	if err := enc.Encode(v); err != nil {
		return err
	}
	out := buf.Bytes()
	if e.tty {
		out = escapeJSONForTerminal(out)
	}
	_, err := e.out.Write(out)
	return err
}

// escapeJSONForTerminal makes JSON safe to print on a terminal. encoding/json
// escapes the C0 controls (and U+2028/2029) but writes DEL, the C1 controls —
// among them U+009B, an 8-bit CSI that many terminals treat as ESC [ — and the
// Unicode format characters (bidirectional overrides, zero-width characters)
// out raw, so a hostile value printed under --json could still drive the
// terminal. Each such rune is rewritten as a \uXXXX escape (a surrogate pair
// above the BMP). That is a valid JSON escape for the same character, so the
// document still parses to exactly the same data. Newlines are kept: after
// encoding, any raw control character is the encoder's own indentation.
func escapeJSONForTerminal(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r != '\n' && r != utf8.RuneError && needsEscape(r) {
			if out == nil {
				out = append(make([]byte, 0, len(b)+16), b[:i]...)
			}
			if r >= 0x10000 {
				hi, lo := utf16.EncodeRune(r)
				out = append(out, fmt.Sprintf(`\u%04x\u%04x`, hi, lo)...)
			} else {
				out = append(out, fmt.Sprintf(`\u%04x`, r)...)
			}
		} else if out != nil {
			out = append(out, b[i:i+size]...)
		}
		i += size
	}
	if out == nil {
		return b
	}
	return out
}

// writeJSONLine emits one compact object per line. Streaming commands use this
// instead of a single array, which could not be printed until the whole stream
// had been buffered.
func (e *env) writeJSONLine(v any) error {
	return e.encodeJSON(v, "")
}

// needsEscape reports whether r is something a terminal might act on rather
// than display: C0/C1 controls (ESC sequences, backspace, carriage return...),
// and the Unicode format and line/paragraph-separator characters, which
// include the bidirectional overrides used to make text read differently from
// what it is.
func needsEscape(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

// escapeText renders s for a terminal: every character needsEscape matches,
// and every byte that is not valid UTF-8, becomes a visible \xNN or \uNNNN
// escape. Runes listed in keep (e.g. "\n\t") are left as they are. Anything
// that came from the server — names, keys, values, config, error messages —
// goes through this before it is printed, so a hostile or compromised server
// cannot rewrite the user's screen, retitle the window or smuggle in a
// command with escape sequences. Printable text is returned unchanged.
func escapeText(s, keep string) string {
	var b strings.Builder
	escaped := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		invalid := r == utf8.RuneError && size == 1
		if invalid || (needsEscape(r) && !strings.ContainsRune(keep, r)) {
			if !escaped {
				b.WriteString(s[:i])
				escaped = true
			}
			switch {
			// Writes to a strings.Builder never fail, so the results are discarded.
			case invalid:
				_, _ = fmt.Fprintf(&b, `\x%02x`, s[i])
			case r < 0x100:
				_, _ = fmt.Fprintf(&b, `\x%02x`, r)
			case r < 0x10000:
				_, _ = fmt.Fprintf(&b, `\u%04x`, r)
			default:
				_, _ = fmt.Fprintf(&b, `\U%08x`, r)
			}
		} else if escaped {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	if !escaped {
		return s
	}
	return b.String()
}

// textValue renders a value for line-oriented output: raw when it is valid
// UTF-8 free of anything escapeText would touch (tabs and newlines would also
// break the one-entry-per-line format), base64-tagged otherwise.
func textValue(value []byte) string {
	if utf8.Valid(value) && escapeText(string(value), "") == string(value) {
		return string(value)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(value)
}

// isTerminal reports whether w is a character device — a person's terminal
// rather than a pipe or file, where raw bytes are what a consumer wants.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// inputName is how a path is referred to in error messages.
func inputName(path string) string {
	if path == "-" {
		return "stdin"
	}
	return path
}

// maxInputBytes caps what is read from a file or stdin. Everything read is held
// in memory, and sent in one RPC the server would refuse well below this; a
// pipe that never ends, or a file that is not what was meant, must not exhaust
// the machine first. A var so tests can lower it.
var maxInputBytes int64 = 64 << 20

// readInput reads path, or stdin when path is "-", up to maxInputBytes.
func readInput(path string) ([]byte, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", inputName(path), err)
	}
	if int64(len(data)) > maxInputBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes, which is the most the CLI reads", inputName(path), maxInputBytes)
	}
	return data, nil
}

// decodeJSONFile unmarshals path (or stdin) into v, rejecting unknown fields so
// a mistyped key is reported instead of silently ignored.
func decodeJSONFile(path string, v any) error {
	data, err := readInput(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parsing %s: %w", inputName(path), err)
	}
	// One value and nothing after it: a second array, or stray text, would
	// otherwise be dropped without a word, and the entries in it never inserted.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("parsing %s: unexpected data after the first JSON value", inputName(path))
	}
	return nil
}

// escapingWriter writes what it is given with its control characters and invalid UTF-8
// escaped, except the newlines and tabs that lay the text out. For the output of the flag
// package, which quotes the command line back as it was typed.
type escapingWriter struct{ w io.Writer }

func (e escapingWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(e.w, escapeText(string(p), "\n\t")); err != nil {
		return 0, err
	}
	return len(p), nil
}
