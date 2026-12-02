package kryptonkv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// KMSConfig selects and configures the external KMS provider used to wrap
// the keyring's own encryption key, in place of deriving it from
// KeyPath/cvc-key.pem (see cipher.go). Currently "aws-kms" is the only
// supported Provider.
type KMSConfig struct {
	Provider string `json:"provider"`
	Region   string `json:"region"`
	KeyID    string `json:"key_id"`
	Endpoint string `json:"endpoint,omitempty"`
	// RequireContext refuses a wrapped-key file from before the encryption context (see
	// kmsEncryptionContext), instead of unwrapping it as it was wrapped. RotateKMSKey
	// writes the file again with one; this is for the operator who wants the downgrade, by
	// editing the file, refused rather than merely harmless (review round 9, R9-L5).
	RequireContext bool `json:"require_context,omitempty"`
}

// Validate refuses a configuration that would send the keyring key somewhere it
// should not go. The provider must be one that exists, and an endpoint, which Encrypt
// sends the plaintext keyring key to, must be https unless it is on this machine:
// a plain http:// endpoint on the network exposed the key on the first run (review
// round 7, R7-L23).
func (c *KMSConfig) Validate() error {
	if c.Provider != "aws-kms" {
		return fmt.Errorf("unsupported KMS provider %q: only \"aws-kms\" is supported", c.Provider)
	}
	if c.Endpoint == "" {
		return nil
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("KMS endpoint %q is not a URL", c.Endpoint)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("KMS endpoint %q is plain http on a host that is not this machine: the keyring key would cross the network in clear; use https", c.Endpoint)
	default:
		return fmt.Errorf("KMS endpoint %q must be an https URL", c.Endpoint)
	}
}

// isLoopbackHost reports whether host is localhost or a loopback address.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// KMSKeyConfig enables KMS-backed keyring key management when non-nil. It
// must be set before Startup and not changed afterward.
var KMSKeyConfig *KMSConfig

// kmsWrappedKeyFile holds the KMS-wrapped keyring key, the KMS-mode
// counterpart to cvc-key.pem.
const kmsWrappedKeyFile = "cvc-kms-key.json"

// kmsTimeout bounds every KMS-touching operation (kmsInitKey, kmsOpenKey,
// RotateKMSKey) as a whole, including loading the AWS config, which can itself
// reach out to the instance metadata service. A var so tests can shrink it.
var kmsTimeout = 30 * time.Second

// kmsRotateMu serialises RotateKMSKey calls with each other. It is deliberately
// not globalStateMu: rotation makes several network round trips, and holding
// the store-wide lock across them would freeze every database operation for as
// long as the KMS endpoint took to answer.
var kmsRotateMu sync.Mutex

// errKMSWrappedKeyExists is returned when initialising a keyring key would
// overwrite an existing cvc-kms-key.json.
var errKMSWrappedKeyExists = errors.New("KMS-wrapped keyring key already exists")

// kmsClient is the minimal seam over a KMS provider that kmsInitKey and
// kmsOpenKey need, so tests can inject a fake instead of talking to real
// AWS.
//
// encCtx is the encryption context the key is bound to (nil for none): KMS refuses to
// decrypt under another one. Decrypt's keyID, when it is not empty, is the key the
// ciphertext must have been made under; KMS refuses another (review round 8, L4).
type kmsClient interface {
	Encrypt(ctx context.Context, keyID string, plaintext []byte, encCtx map[string]string) ([]byte, error)
	Decrypt(ctx context.Context, keyID string, ciphertext []byte, encCtx map[string]string) ([]byte, error)
}

// newKMSClientFn builds the real KMS client for cfg. Tests overwrite this to
// inject a fake.
var newKMSClientFn = func(ctx context.Context, cfg *KMSConfig) (kmsClient, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(cfg.Region))
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	svc := kms.NewFromConfig(awsCfg, func(o *kms.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = &cfg.Endpoint
		}
	})
	return &awsKMSClient{svc: svc}, nil
}

// awsKMSClient adapts the aws-sdk-go-v2 KMS client to kmsClient.
type awsKMSClient struct {
	svc *kms.Client
}

func (c *awsKMSClient) Encrypt(ctx context.Context, keyID string, plaintext []byte, encCtx map[string]string) ([]byte, error) {
	out, err := c.svc.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             &keyID,
		Plaintext:         plaintext,
		EncryptionContext: encCtx,
	})
	if err != nil {
		return nil, err
	}
	return out.CiphertextBlob, nil
}

func (c *awsKMSClient) Decrypt(ctx context.Context, keyID string, ciphertext []byte, encCtx map[string]string) ([]byte, error) {
	// Without a KeyId KMS derives the key from the ciphertext's own metadata, and
	// takes any ciphertext this principal can decrypt for the keyring key. With one it
	// refuses a ciphertext made under another key.
	in := &kms.DecryptInput{
		CiphertextBlob:    ciphertext,
		EncryptionContext: encCtx,
	}
	if keyID != "" {
		in.KeyId = &keyID
	}
	out, err := c.svc.Decrypt(ctx, in)
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}

// kmsWrappedKey is the on-disk shape of KeyPath/cvc-kms-key.json.
type kmsWrappedKey struct {
	Provider   string `json:"provider"`
	KeyID      string `json:"key_id"`
	Ciphertext []byte `json:"ciphertext"`
	// Version is kmsWrappedKeyVersion for a key wrapped with the encryption context
	// (see kmsEncryptionContext), and absent from a file written before there was one.
	// Such a file is unwrapped as it was wrapped, without a context, until RotateKMSKey
	// writes it again.
	Version int `json:"version,omitempty"`
}

// kmsWrappedKeyVersion is the version of what this program writes.
const kmsWrappedKeyVersion = 2

// kmsEncryptionContext is what the keyring key is wrapped with, so that a ciphertext
// that was made for something else under the same KMS key, by this principal or
// another, does not unwrap as the keyring key. It names the purpose and not the
// store: the file that would say which store is the one an attacker would be editing.
func kmsEncryptionContext() map[string]string {
	return map[string]string{"kv-purpose": "keyring-key"}
}

// encryptionContext is the context w was wrapped with, nil for a file written before
// there was one.
func (w kmsWrappedKey) encryptionContext() map[string]string {
	if w.Version >= 2 {
		return kmsEncryptionContext()
	}
	return nil
}

// check refuses a wrapped-key file this program cannot have written for cfg's
// provider, or one from a newer version that it would unwrap the wrong way.
func (w kmsWrappedKey) check(provider string) error {
	if w.Version > kmsWrappedKeyVersion {
		return fmt.Errorf("the KMS-wrapped keyring key is version %d, newer than this program understands (%d)", w.Version, kmsWrappedKeyVersion)
	}
	if w.Provider != "" && w.Provider != provider {
		return fmt.Errorf("the KMS-wrapped keyring key was wrapped by provider %q, but --kms-config says %q", w.Provider, provider)
	}
	return nil
}

// kmsDecryptKeyID is the key to name when unwrapping a key that was wrapped under
// keyID: that key, so KMS refuses a ciphertext made under another. An alias is not
// named: it can be pointed at another key, as operators do to rotate one, and
// naming it would then refuse a ciphertext KMS can still decrypt.
func kmsDecryptKeyID(keyID string) string {
	if strings.HasPrefix(keyID, "alias/") || strings.Contains(keyID, ":alias/") {
		return ""
	}
	return keyID
}

// kmsUnwrap decrypts w's ciphertext, naming the key KMS must hold it to. The file says
// which key that is, and a file edited to say nothing named none; the operator's own
// configuration is the fallback, so that blanking the field does not turn the check off
// (review round 9, R9-L5). When KMS refuses the file's key and the configuration names
// another, the configuration's is tried: a copy of the store opened in another region,
// against that region's replica of a multi-Region key, cannot name the key's ARN from the
// region it was made in, and KMS refuses the key ID outright (R9-L6). Both are the
// operator's to say, and either way KMS still checks the ciphertext against the key it is
// named.
func kmsUnwrap(ctx context.Context, client kmsClient, w kmsWrappedKey, cfg *KMSConfig) ([]byte, error) {
	pin := kmsDecryptKeyID(w.KeyID)
	if pin == "" {
		pin = kmsDecryptKeyID(cfg.KeyID)
	}
	plaintext, err := client.Decrypt(ctx, pin, w.Ciphertext, w.encryptionContext())
	if err == nil {
		return plaintext, nil
	}
	if alt := kmsDecryptKeyID(cfg.KeyID); alt != "" && alt != pin {
		if plaintext, altErr := client.Decrypt(ctx, alt, w.Ciphertext, w.encryptionContext()); altErr == nil {
			log.Printf("warning: KMS refused key %q, which the wrapped-key file names, and unwrapped the keyring key under %q, from --kms-config: if this is a copy of the store in another region, run RotateKMSKey (--kms-rotate-to) so the file names the key this region uses", pin, alt)
			return plaintext, nil
		}
	}
	return nil, err
}

// EKMSKeyUnavailable is returned when the keyring's KMS-wrapped key could
// not be unwrapped — most commonly because the CMK that originally wrapped
// it has been disabled, scheduled for deletion, or had access revoked.
// KeyID names the CMK the wrapped file references. Recovery requires either
// restoring access to that CMK, or, if a rotation had already completed
// beforehand, pointing --kms-config at the CMK RotateKMSKey last wrapped
// onto.
type EKMSKeyUnavailable struct {
	KeyID   string
	Wrapped error
}

// Error implements the error interface.
func (e *EKMSKeyUnavailable) Error() string {
	return fmt.Sprintf("KMS key material unavailable for key_id %q (disabled, scheduled for deletion, or access revoked?; if you already rotated onto a new key, check --kms-config points at it): %v", e.KeyID, e.Wrapped)
}

// Unwrap returns the wrapped error, enabling errors.Is / errors.As.
func (e *EKMSKeyUnavailable) Unwrap() error {
	return e.Wrapped
}

// writeKMSWrappedKeyAtomic marshals wrapped and writes it to
// KeyPath/cvc-kms-key.json, writing to a temp file in the same directory,
// syncing it, and then committing it under the final name by rename or link.
// Both commits are atomic and the data is on disk before either happens, so a
// crash or power loss mid-write cannot leave a partial or empty file in place
// of the one file standing between the keyring and total data loss: afterwards
// the target holds either the previous contents or the complete new ones. (A
// leftover ".tmp-" file may remain, and if the directory entry itself had not
// reached disk the previous file is what survives.)
//
// With overwrite true the commit is a rename over any existing file (rotation).
// With overwrite false it is a hard link, which fails if the target already
// exists, so first-time initialisation can never replace a wrapped key it did
// not create; errKMSWrappedKeyExists is returned in that case.
func writeKMSWrappedKeyAtomic(wrapped kmsWrappedKey, overwrite bool) error {
	data, err := json.Marshal(wrapped)
	if err != nil {
		return fmt.Errorf("marshaling KMS-wrapped key: %w", err)
	}
	if err := os.MkdirAll(KeyPath, 0700); err != nil {
		return fmt.Errorf("creating key path: %w", err)
	}
	wrappedPath := path.Join(KeyPath, kmsWrappedKeyFile)
	tmpSuffix, err := randomValues(8)
	if err != nil {
		return fmt.Errorf("generating temp file suffix: %w", err)
	}
	tmpPath := wrappedPath + ".tmp-" + string(tmpSuffix)
	if err := writeFileSynced(tmpPath, data, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("writing KMS-wrapped key: %w", err)
	}

	if overwrite {
		if err := os.Rename(tmpPath, wrappedPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("committing KMS-wrapped key: %w", err)
		}
	} else {
		linkErr := os.Link(tmpPath, wrappedPath)
		if linkErr == nil {
			_ = os.Remove(tmpPath)
		} else if errors.Is(linkErr, fs.ErrExist) {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("%w at %s", errKMSWrappedKeyExists, wrappedPath)
		} else if !linkUnsupported(linkErr) {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("committing KMS-wrapped key: %w", linkErr)
		} else {
			// The filesystem may not support hard links (some network or FUSE
			// mounts). Fall back to a rename made under a lock (see renameIfAbsent),
			// which two first runs cannot both win (review round 7, R7-L22).
			existed, err := renameIfAbsent(tmpPath, wrappedPath)
			if existed {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("%w at %s", errKMSWrappedKeyExists, wrappedPath)
			}
			if err != nil {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("committing KMS-wrapped key: %w", err)
			}
		}
	}

	// Persist the directory entry too, or the rename/link itself can be lost on power failure, which brings
	// the old file back: the old key, for a rotation, which is then told it may retire it (review round 13,
	// R13-L11). The error is returned, and the caller is told not to rely on the new file until it is sure.
	if err := syncDir(KeyPath); err != nil {
		return fmt.Errorf("syncing %s after committing the KMS-wrapped key: %w (the new file is in place but may not survive a power failure; until it is known to have, do not retire the KMS key it replaces)", KeyPath, err)
	}
	return nil
}

// writeFileSynced creates name exclusively, writes data, and fsyncs it before
// closing, so the bytes are on disk before the caller renames the file into
// place.
func writeFileSynced(name string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// kmsInitKey generates a random keyring key, wraps it via KMS under
// cfg.KeyID, persists the wrapped ciphertext to KeyPath/cvc-kms-key.json,
// and returns the plaintext key. cvc-key.pem plays no role in this path.
//
// It refuses to run if cvc-kms-key.json already exists: first-run is decided
// by whether StorePath exists, so a mistyped --store-path combined with the
// real --key-path would otherwise replace the wrapped key that every existing
// database depends on. Remove the file by hand only if no store was ever
// encrypted with it.
func kmsInitKey(ctx context.Context, cfg *KMSConfig) ([]byte, error) {
	if _, statErr := os.Stat(path.Join(KeyPath, kmsWrappedKeyFile)); statErr == nil {
		return nil, fmt.Errorf("%w at %s: refusing to create a new keyring key over it (is --store-path %q the store this key belongs to? remove the file only if no database was ever encrypted with it)",
			errKMSWrappedKeyExists, path.Join(KeyPath, kmsWrappedKeyFile), StorePath)
	}

	ctx, cancel := context.WithTimeout(ctx, kmsTimeout)
	defer cancel()

	// Full-entropy bytes: randomValues draws from a 62-letter alphabet, about 190 bits
	// of a 256-bit key (review round 6, G-N7).
	plaintext, err := randomKey(keyLength)
	if err != nil {
		return nil, fmt.Errorf("generating keyring key: %w", err)
	}
	done := false
	defer func() {
		if !done {
			zeroBytes(plaintext) // the key that was made and is not going to be used
		}
	}()

	client, err := newKMSClientFn(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ciphertext, err := client.Encrypt(ctx, cfg.KeyID, plaintext, kmsEncryptionContext())
	if err != nil {
		return nil, fmt.Errorf("wrapping keyring key via KMS: %w", err)
	}

	// Verify the round trip before anything is written, as RotateKMSKey does: the keyring is created
	// under this key held in memory, so a first start that succeeded on ciphertext KMS cannot give
	// back (an empty or junk one from a misbehaving endpoint, or a policy that allows kms:Encrypt and
	// not kms:Decrypt) is a restart that fails until the policy is fixed, or for good if it cannot be
	// (review round 13, R13-L2). Nothing has been written yet, so the failure leaves nothing behind.
	roundTrip, err := client.Decrypt(ctx, kmsDecryptKeyID(cfg.KeyID), ciphertext, kmsEncryptionContext())
	if err != nil {
		return nil, fmt.Errorf("verifying the KMS-wrapped keyring key round-trip: %w (the credentials must be allowed both kms:Encrypt and kms:Decrypt on the key, or a restart could not open the keyring)", err)
	}
	defer zeroBytes(roundTrip)
	if !bytes.Equal(roundTrip, plaintext) {
		return nil, errors.New("verifying the KMS-wrapped keyring key round-trip: the decrypted value does not match the original; refusing to create the keyring under a key that could not be opened again")
	}

	wrapped := kmsWrappedKey{
		Provider:   cfg.Provider,
		KeyID:      cfg.KeyID,
		Ciphertext: ciphertext,
		Version:    kmsWrappedKeyVersion,
	}
	if err := writeKMSWrappedKeyAtomic(wrapped, false); err != nil {
		return nil, err
	}
	done = true
	return plaintext, nil
}

// kmsOpenKey reads the KMS-wrapped keyring key from
// KeyPath/cvc-kms-key.json and unwraps it via KMS, returning the plaintext
// key. A missing wrapped file is an error, never a cue to mint a new key: this
// runs when the store already exists, and a fresh key could not open its
// keyring anyway.
func kmsOpenKey(ctx context.Context, cfg *KMSConfig) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, kmsTimeout)
	defer cancel()

	wrappedPath := path.Join(KeyPath, kmsWrappedKeyFile)
	data, err := os.ReadFile(wrappedPath)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("KMS-wrapped keyring key not found at %s: restore it from backup, or check --key-path", wrappedPath)
	}
	if err != nil {
		return nil, fmt.Errorf("reading KMS-wrapped key: %w", err)
	}

	var wrapped kmsWrappedKey
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return nil, fmt.Errorf("parsing KMS-wrapped key: %w", err)
	}

	if err := wrapped.check(cfg.Provider); err != nil {
		return nil, err
	}

	client, err := newKMSClientFn(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.RequireContext && wrapped.Version < 2 {
		return nil, fmt.Errorf("the KMS-wrapped keyring key at %s was wrapped without an encryption context, and --kms-config has require_context set", wrappedPath)
	}
	plaintext, err := kmsUnwrap(ctx, client, wrapped, cfg)
	if err != nil {
		return nil, fmt.Errorf("unwrapping keyring key via KMS: %w", &EKMSKeyUnavailable{KeyID: wrapped.KeyID, Wrapped: err})
	}
	// The plaintext becomes the Badger encryption key, and Badger picks AES-128,
	// -192 or -256 by its length: a 16 or 24 byte value would quietly select a
	// weaker cipher. Only keyLength bytes are what kmsInitKey wraps, so anything else
	// is the wrong file or a misbehaving endpoint (review round 6, G-N7).
	if len(plaintext) != keyLength {
		n := len(plaintext)
		zeroBytes(plaintext)
		return nil, fmt.Errorf("unwrapped keyring key is %d bytes, want %d: %s is not a key this program wrapped, or the KMS endpoint returned something else", n, keyLength, wrappedPath)
	}

	// Said, not mended. Rewriting the file here, on every server start, raced
	// RotateKMSKey (a start that had read the file under key A wrote its re-wrap back over
	// the result of a rotation to B, and the operator who then retired A lost the keyring
	// key), wrote a file nothing had shown belonged to this store, and did it with a KMS
	// call on a start-up path (review round 10, R10-M4). RotateKMSKey, which the operator
	// runs on purpose and which holds its own lock, is the way.
	if wrapped.Version < 2 {
		log.Printf("warning: the KMS-wrapped keyring key was wrapped without an encryption context; to rewrite it with one, run RotateKMSKey (--kms-rotate-to, with a config naming the same key_id), or set \"require_context\" in --kms-config to refuse such a file")
	}

	if wrapped.KeyID != cfg.KeyID {
		log.Printf("warning: keyring key is still wrapped under KMS key %q but --kms-config specifies %q; run RotateKMSKey (--kms-rotate-to) to rewrap before revoking the old key's material", wrapped.KeyID, cfg.KeyID)
	}

	return plaintext, nil
}

// RotateKMSKey re-wraps the keyring key currently persisted at
// KeyPath/cvc-kms-key.json from oldCfg's CMK onto newCfg's CMK, without
// ever changing the plaintext keyring key itself — and therefore without
// touching lock.db or any other on-disk database. After this returns nil,
// nothing on disk references oldCfg's key material, so the operator can
// safely disable or schedule deletion of the old CMK, as long as
// --kms-config is updated to newCfg before the next restart.
//
// RotateKMSKey does not require Startup to have been called: it only reads
// and writes KeyPath/cvc-kms-key.json.
func RotateKMSKey(ctx context.Context, oldCfg, newCfg *KMSConfig) error {
	if oldCfg == nil {
		return errors.New("old KMS config is required")
	}
	if newCfg == nil || newCfg.Provider == "" || newCfg.Region == "" || newCfg.KeyID == "" {
		return errors.New("new KMS config must set provider, region, and key_id")
	}

	kmsRotateMu.Lock()
	defer kmsRotateMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, kmsTimeout)
	defer cancel()

	wrappedPath := path.Join(KeyPath, kmsWrappedKeyFile)
	data, err := os.ReadFile(wrappedPath)
	if os.IsNotExist(err) {
		return fmt.Errorf("no existing KMS-wrapped keyring key at %s: nothing to rotate", wrappedPath)
	}
	if err != nil {
		return fmt.Errorf("reading KMS-wrapped key: %w", err)
	}
	var wrapped kmsWrappedKey
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return fmt.Errorf("parsing KMS-wrapped key: %w", err)
	}

	if err := wrapped.check(oldCfg.Provider); err != nil {
		return err
	}

	oldClient, err := newKMSClientFn(ctx, oldCfg)
	if err != nil {
		return err
	}
	plaintext, err := kmsUnwrap(ctx, oldClient, wrapped, oldCfg)
	if err != nil {
		return fmt.Errorf("unwrapping keyring key via old KMS key: %w", &EKMSKeyUnavailable{KeyID: wrapped.KeyID, Wrapped: err})
	}
	defer zeroBytes(plaintext)

	newClient, err := newKMSClientFn(ctx, newCfg)
	if err != nil {
		return err
	}
	newCiphertext, err := newClient.Encrypt(ctx, newCfg.KeyID, plaintext, kmsEncryptionContext())
	if err != nil {
		return fmt.Errorf("wrapping keyring key via new KMS key: %w", err)
	}

	// Verify the round trip before committing anything to disk: a
	// misbehaving KMS-compatible endpoint that "succeeds" without actually
	// producing decryptable ciphertext must not be allowed to overwrite the
	// only file standing between the keyring and total data loss.
	roundTrip, err := newClient.Decrypt(ctx, kmsDecryptKeyID(newCfg.KeyID), newCiphertext, kmsEncryptionContext())
	if err != nil {
		return fmt.Errorf("verifying new KMS-wrapped key round-trip: %w", err)
	}
	if !bytes.Equal(roundTrip, plaintext) {
		return errors.New("verifying new KMS-wrapped key round-trip: decrypted value does not match original — refusing to commit")
	}

	newWrapped := kmsWrappedKey{
		Provider:   newCfg.Provider,
		KeyID:      newCfg.KeyID,
		Ciphertext: newCiphertext,
		Version:    kmsWrappedKeyVersion,
	}
	if err := writeKMSWrappedKeyAtomic(newWrapped, true); err != nil {
		return err
	}

	activeMetrics().RecordKeyRotation(wrapped.KeyID, newCfg.KeyID, 0)
	log.Printf("KMS keyring key rotated: %s -> %s", wrapped.KeyID, newCfg.KeyID)
	return nil
}

// zeroBytes best-effort clears b in place. Not a hard guarantee against
// copies the Go runtime/GC may have made, but cheap defense-in-depth for a
// plaintext key that's no longer needed.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
