package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
)

// The persisted payload of a hash, set, list or sorted set was bare JSON, told
// apart from its other formats by its shape, with nothing to say what wrote it or
// whether it is whole. A value that did not parse could not be told from one that
// something had damaged, and a format change would have had nothing to key on.
// A payload written to disk now carries a header:
//
//	0x00 'C' 'K' 'V'   magic (a NUL cannot begin JSON, so no older payload has it)
//	version            one byte, payloadVersion
//	crc32              four bytes, big endian, IEEE, of what follows
//	body               the JSON as before, in whichever of its two shapes
//
// Strings and the "e:" expiry entries carry the same header:
// a flipped bit in a string changed its value, and one in a TTL made it
// permanent, with nothing to notice either. Strings are raw bytes of any value, so
// the header cannot be told from the start of a value that happens to begin with the
// magic; the writers see to that (sealString): a string on disk is always sealed, and
// one in a replication snapshot, which is never tagged, is sealed when, and only when,
// it begins with the magic. This build reads a payload with or without the header, since
// a snapshot's header are bare.
const (
	payloadMagic     = "\x00CKV"
	payloadVersion   = 1
	payloadHeaderLen = len(payloadMagic) + 1 + 4
)

var (
	// errPayloadTooNew is a payload whose version this build does not know: a newer
	// build wrote it. It is not damaged and must be left where it is.
	errPayloadTooNew = errors.New("written by a newer version")
	// errPayloadDamaged is a payload whose header is cut short or whose checksum
	// does not match its body.
	errPayloadDamaged = errors.New("damaged")
)

// sealPayload puts the header on body.
func sealPayload(body []byte) []byte {
	out := make([]byte, payloadHeaderLen+len(body))
	copy(out, payloadMagic)
	out[len(payloadMagic)] = payloadVersion
	binary.BigEndian.PutUint32(out[len(payloadMagic)+1:], crc32.ChecksumIEEE(body))
	copy(out[payloadHeaderLen:], body)
	return out
}

// openPayload returns the body of a payload, checking the header if it has one. One
// without the magic is a payload from before the header, and is its own body.
func openPayload(b []byte) ([]byte, error) {
	if len(b) == 0 || b[0] != payloadMagic[0] {
		return b, nil
	}
	if len(b) < len(payloadMagic) || string(b[:len(payloadMagic)]) != payloadMagic {
		return nil, fmt.Errorf("%w: a header that is not this format's", errPayloadDamaged)
	}
	if len(b) < payloadHeaderLen {
		return nil, fmt.Errorf("%w: the header is cut short", errPayloadDamaged)
	}
	if v := b[len(payloadMagic)]; v != payloadVersion {
		return nil, fmt.Errorf("%w (format version %d; this build reads %d)", errPayloadTooNew, v, payloadVersion)
	}
	body := b[payloadHeaderLen:]
	if want := binary.BigEndian.Uint32(b[len(payloadMagic)+1:]); crc32.ChecksumIEEE(body) != want {
		return nil, fmt.Errorf("%w: the checksum does not match", errPayloadDamaged)
	}
	return body, nil
}

// sealString is the bytes to store for a string: the header and the string, built in one
// copy (a string can be tens of megabytes, and a save holds every one of them at once).
// tagged is whether this write carries headers at all; when it does not, a string that
// begins with the magic is sealed anyway, so that a reader (openString) never takes the
// start of a value for a header.
func sealString(s string, tagged bool) []byte {
	if !tagged && !strings.HasPrefix(s, payloadMagic) {
		return []byte(s)
	}
	out := make([]byte, payloadHeaderLen+len(s))
	copy(out, payloadMagic)
	out[len(payloadMagic)] = payloadVersion
	copy(out[payloadHeaderLen:], s)
	binary.BigEndian.PutUint32(out[len(payloadMagic)+1:], crc32.ChecksumIEEE(out[payloadHeaderLen:]))
	return out
}

// openString is openPayload for a string, which may be any bytes: only a value that
// begins with the whole magic is a sealed one, since a bare one can begin with a NUL
// and is its own value.
//
// A bit flipped inside the magic itself of a sealed string turns it into a bare one,
// and its header is then read as part of the value: the checksum cannot cover its own
// marker, and a string has no shape (as a hash has JSON) to give it away.
func openString(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte(payloadMagic)) {
		return b, nil
	}
	return openPayload(b)
}
