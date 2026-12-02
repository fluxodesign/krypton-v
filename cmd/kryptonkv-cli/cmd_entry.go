package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	kryptonkvv1 "github.com/fluxodesign/krypton-v/gen/kryptonkv/v1"
)

// entryArgs parses "<db> <key> (<value> | --value-file <file|->)" for put and
// update. A value on the command line is visible to every user of the machine in
// the process list, so for anything sensitive --value-file reads it from a file,
// or from stdin with "-", exactly as it is (a trailing newline included).
func entryArgs(cmd string, args []string) (db, key string, value []byte, err error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	valueFile := fs.String("value-file", "", `read the value from this file, or "-" for stdin, instead of the command line`)
	positional, err := parseFlags(fs, args)
	if err != nil {
		return "", "", nil, flagError(err)
	}
	want := 3
	if *valueFile != "" {
		want = 2
	}
	if len(positional) != want {
		if *valueFile != "" {
			return "", "", nil, usagef("%s needs <db> <key> and no value argument when --value-file is given, got %d arguments", cmd, len(positional))
		}
		return "", "", nil, usagef("%s needs <db> <key> <value>, got %d arguments", cmd, len(positional))
	}
	db, key = positional[0], positional[1]
	if *valueFile == "" {
		return db, key, []byte(positional[2]), nil
	}
	value, err = readInput(*valueFile)
	if err != nil {
		return "", "", nil, err
	}
	return db, key, value, nil
}

func cmdPut(e *env, args []string) error {
	db, key, value, err := entryArgs("put", args)
	if err != nil {
		return err
	}

	ctx, cancel := e.ctx()
	defer cancel()
	req := &kryptonkvv1.InsertEntryRequest{DbName: db, Key: key, Value: value}
	if _, err := e.client.InsertEntry(ctx, req); err != nil {
		return err
	}

	return e.emit(okResult{OK: true}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "inserted %s into %s\n", escapeText(key, ""), escapeText(db, ""))
	})
}

func cmdUpdate(e *env, args []string) error {
	db, key, value, err := entryArgs("update", args)
	if err != nil {
		return err
	}

	ctx, cancel := e.ctx()
	defer cancel()
	req := &kryptonkvv1.UpdateEntryRequest{DbName: db, Key: key, Value: value}
	if _, err := e.client.UpdateEntry(ctx, req); err != nil {
		return err
	}

	return e.emit(okResult{OK: true}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "updated %s in %s\n", escapeText(key, ""), escapeText(db, ""))
	})
}

func cmdRemove(e *env, args []string) error {
	if len(args) != 2 {
		return usagef("rm needs <db> <key>, got %d arguments", len(args))
	}
	db, key := args[0], args[1]

	ctx, cancel := e.ctx()
	defer cancel()
	if _, err := e.client.RemoveEntry(ctx, &kryptonkvv1.RemoveEntryRequest{DbName: db, Key: key}); err != nil {
		return err
	}

	return e.emit(okResult{OK: true}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "removed %s from %s\n", escapeText(key, ""), escapeText(db, ""))
	})
}

func cmdGet(e *env, args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	raw := fs.Bool("raw", false, "write the value's exact bytes and nothing else, even to a terminal")
	escape := fs.Bool("escape", false, "show the value as escaped text, even when stdout is not a terminal")
	positional, err := parseFlags(fs, args)
	if err != nil {
		return flagError(err)
	}
	if len(positional) != 2 {
		return usagef("get needs <db> <key>, got %d arguments", len(positional))
	}
	if *raw && *escape {
		return usagef("--raw and --escape contradict each other")
	}
	db, key := positional[0], positional[1]

	ctx, cancel := e.ctx()
	defer cancel()
	resp, err := e.client.GetEntry(ctx, &kryptonkvv1.GetEntryRequest{DbName: db, Key: key})
	if err != nil {
		return err
	}

	value := resp.GetValue()
	return e.emit(newEntryResult(key, value), func(w io.Writer) {
		if *raw {
			// Exactly the bytes stored: no escaping, no added newline.
			_, _ = w.Write(value)
			return
		}
		if e.tty || *escape {
			// A person's terminal: show the value, but never let it act as
			// escape sequences. Newlines and tabs are harmless and kept.
			_, _ = io.WriteString(w, escapeText(string(value), "\n\t"))
		} else {
			// Write the value verbatim so it can be piped somewhere useful.
			_, _ = w.Write(value)
		}
		_, _ = fmt.Fprintln(w)
	})
}

func cmdAll(e *env, args []string) error {
	if len(args) != 1 {
		return usagef("all needs <db>, got %d arguments", len(args))
	}
	db := args[0]

	ctx, cancel := e.ctx()
	defer cancel()
	stream, err := e.client.GetAll(ctx, &kryptonkvv1.GetAllRequest{DbName: db})
	if err != nil {
		return err
	}

	count := 0
	for {
		entry, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		count++

		if e.jsonOut {
			if err := e.writeJSONLine(entryResultFor(entry)); err != nil {
				return err
			}
			continue
		}
		_, _ = fmt.Fprintf(e.out, "%s\t%s\n", escapeText(entry.GetKey(), ""), textValue(entry.GetValue()))
	}

	if count == 0 && !e.jsonOut {
		_, _ = fmt.Fprintln(e.out, "no entries")
	}
	return nil
}

// entryInput is one element of the batch-insert --file array:
//
//	[
//	  {"key": "alpha", "value": "one"},
//	  {"key": "beta",  "value": "AQIDBA==", "encoding": "base64"}
//	]
//
// encoding defaults to "utf8".
type entryInput struct {
	Key      string `json:"key"`
	KeyB64   string `json:"key_b64"` // the exact key, when it is not valid UTF-8; used instead of Key
	Value    string `json:"value"`
	Encoding string `json:"encoding"`
}

func cmdBatchInsert(e *env, args []string) error {
	fs := flag.NewFlagSet("batch-insert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "", `JSON file of entries to insert, or "-" for stdin`)
	positional, err := parseFlags(fs, args)
	if err != nil {
		return flagError(err)
	}
	if len(positional) != 1 {
		return usagef("batch-insert needs exactly one database name, got %d", len(positional))
	}
	if *file == "" {
		return usagef("batch-insert needs --file")
	}
	db := positional[0]

	entries, err := readEntries(*file)
	if err != nil {
		return err
	}

	ctx, cancel := e.ctx()
	defer cancel()
	resp, err := e.client.BatchInsert(ctx, &kryptonkvv1.BatchInsertRequest{DbName: db, Entries: entries})
	if err != nil {
		return err
	}

	count := resp.GetCount()
	return e.emit(countResult{OK: true, Count: count}, func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "inserted %d entries into %s\n", count, escapeText(db, ""))
	})
}

func readEntries(path string) ([]*kryptonkvv1.Entry, error) {
	var inputs []entryInput
	if err := decodeJSONFile(path, &inputs); err != nil {
		return nil, err
	}
	name := inputName(path)
	if len(inputs) == 0 {
		return nil, fmt.Errorf("%s contains no entries", name)
	}

	entries := make([]*kryptonkvv1.Entry, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for i, in := range inputs {
		var rawKey []byte
		if in.KeyB64 != "" {
			var err error
			if rawKey, err = base64.StdEncoding.DecodeString(in.KeyB64); err != nil {
				return nil, fmt.Errorf("%s: entry %d: invalid key_b64: %w", name, i, err)
			}
			in.Key = string(rawKey)
		}
		if in.Key == "" {
			return nil, fmt.Errorf("%s: entry %d has an empty key", name, i)
		}
		// The server batches into a map, so a duplicate key would silently
		// drop one of the two values rather than insert both.
		if _, dup := seen[in.Key]; dup {
			return nil, fmt.Errorf("%s: duplicate key %q", name, in.Key)
		}
		seen[in.Key] = struct{}{}

		value, err := decodeEntryValue(in)
		if err != nil {
			return nil, fmt.Errorf("%s: entry %d (%q): %w", name, i, in.Key, err)
		}
		entries = append(entries, &kryptonkvv1.Entry{Key: strings.ToValidUTF8(in.Key, "\uFFFD"), Value: value, RawKey: rawKey})
	}
	return entries, nil
}

func decodeEntryValue(in entryInput) ([]byte, error) {
	switch in.Encoding {
	case "", "utf8":
		return []byte(in.Value), nil
	case "base64":
		value, err := base64.StdEncoding.DecodeString(in.Value)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 value: %w", err)
		}
		return value, nil
	default:
		return nil, fmt.Errorf("unknown encoding %q, want \"utf8\" or \"base64\"", in.Encoding)
	}
}
