package kryptonkv

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKMSClient is a reversible stand-in for a real KMS provider, letting
// kmsInitKey/kmsOpenKey/RotateKMSKey tests exercise file I/O and the
// wrap/unwrap control flow without talking to real AWS. Ciphertext embeds
// the key ID it was wrapped under (length-prefixed, so key IDs containing
// ":" like real ARNs are safe to use), so Decrypt can look it up in
// revoked — simulating a CMK whose key material has been disabled, deleted,
// or had access revoked.
type fakeKMSClient struct {
	revoked map[string]bool
}

// The ciphertext also embeds the encryption context it was made with, and Decrypt
// refuses one that is given another, or a key ID that is not the one it was made
// under, as KMS does.
func (f *fakeKMSClient) Encrypt(_ context.Context, keyID string, plaintext []byte, encCtx map[string]string) ([]byte, error) {
	if f.revoked[keyID] {
		return nil, errors.New("fakeKMSClient: key is disabled")
	}
	ctxJSON, _ := json.Marshal(encCtx)
	buf := make([]byte, 2+len(keyID)+2+len(ctxJSON)+len(plaintext))
	binary.BigEndian.PutUint16(buf, uint16(len(keyID)))
	copy(buf[2:], keyID)
	binary.BigEndian.PutUint16(buf[2+len(keyID):], uint16(len(ctxJSON)))
	copy(buf[2+len(keyID)+2:], ctxJSON)
	copy(buf[2+len(keyID)+2+len(ctxJSON):], plaintext)
	return buf, nil
}

func (f *fakeKMSClient) Decrypt(_ context.Context, keyID string, ciphertext []byte, encCtx map[string]string) ([]byte, error) {
	notOurs := errors.New("fakeKMSClient: not a value produced by Encrypt")
	if len(ciphertext) < 2 {
		return nil, notOurs
	}
	n := int(binary.BigEndian.Uint16(ciphertext))
	if len(ciphertext) < 2+n+2 {
		return nil, notOurs
	}
	embedded := string(ciphertext[2 : 2+n])
	m := int(binary.BigEndian.Uint16(ciphertext[2+n:]))
	if len(ciphertext) < 2+n+2+m {
		return nil, notOurs
	}
	if f.revoked[embedded] {
		return nil, errors.New("fakeKMSClient: key is disabled")
	}
	if keyID != "" && keyID != embedded {
		return nil, fmt.Errorf("fakeKMSClient: ciphertext was made under key %q, not %q", embedded, keyID)
	}
	want, _ := json.Marshal(encCtx)
	if string(ciphertext[2+n+2:2+n+2+m]) != string(want) {
		return nil, errors.New("fakeKMSClient: encryption context does not match")
	}
	out := make([]byte, len(ciphertext)-2-n-2-m)
	copy(out, ciphertext[2+n+2+m:])
	return out, nil
}

// brokenRoundTripKMSClient wraps a working client for Encrypt but always
// returns the wrong plaintext from Decrypt, simulating a misbehaving
// KMS-compatible endpoint — used to test that RotateKMSKey's own
// post-wrap verification refuses to commit rather than trusting it blindly.
type brokenRoundTripKMSClient struct {
	inner kmsClient
}

func (b *brokenRoundTripKMSClient) Encrypt(ctx context.Context, keyID string, plaintext []byte, encCtx map[string]string) ([]byte, error) {
	return b.inner.Encrypt(ctx, keyID, plaintext, encCtx)
}

func (b *brokenRoundTripKMSClient) Decrypt(_ context.Context, _ string, _ []byte, _ map[string]string) ([]byte, error) {
	return []byte("not-the-original-plaintext"), nil
}

// kmsTestSetup points KeyPath at a fresh temp dir for the duration of the
// test and restores the previous value on cleanup.
func kmsTestSetup(t *testing.T) {
	t.Helper()
	prev := KeyPath
	KeyPath = t.TempDir()
	t.Cleanup(func() { KeyPath = prev })
}

func readWrappedKMSKey(t *testing.T) kmsWrappedKey {
	t.Helper()
	data, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)
	var wrapped kmsWrappedKey
	assert.Nil(t, json.Unmarshal(data, &wrapped))
	return wrapped
}

// stubClientForKeyID returns a newKMSClientFn that routes to oldClient for
// oldCfg.KeyID and newClient for anything else.
func stubClientForKeyID(oldKeyID string, oldClient, newClient kmsClient) func(context.Context, *KMSConfig) (kmsClient, error) {
	return func(_ context.Context, cfg *KMSConfig) (kmsClient, error) {
		if cfg.KeyID == oldKeyID {
			return oldClient, nil
		}
		return newClient, nil
	}
}

// activate localstack before starting
func TestRotateKMSKeyRewrapsOntoNewCMK(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	newCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}
	oldClient := &fakeKMSClient{}
	newClient := &fakeKMSClient{}

	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = stubClientForKeyID(oldCfg.KeyID, oldClient, newClient)

	plaintext, err := kmsInitKey(context.Background(), oldCfg)
	assert.Nil(t, err)

	assert.Nil(t, RotateKMSKey(context.Background(), oldCfg, newCfg))

	wrapped := readWrappedKMSKey(t)
	assert.Equal(t, newCfg.KeyID, wrapped.KeyID)
	assert.Equal(t, newCfg.Provider, wrapped.Provider)

	// The plaintext keyring key itself must be byte-identical after
	// rotation — only the envelope (which CMK wraps it) changed, so
	// lock.db never needed to change.
	reopened, err := kmsOpenKey(context.Background(), newCfg)
	assert.Nil(t, err)
	assert.Equal(t, plaintext, reopened)
}

func TestRotateKMSKeyFailsIfOldCMKRevoked(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	newCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}
	oldClient := &fakeKMSClient{}
	newClient := &fakeKMSClient{}

	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = stubClientForKeyID(oldCfg.KeyID, oldClient, newClient)

	_, err := kmsInitKey(context.Background(), oldCfg)
	assert.Nil(t, err)
	before, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)

	// Revoke the old CMK's key material after it already wrapped the key.
	oldClient.revoked = map[string]bool{oldCfg.KeyID: true}

	err = RotateKMSKey(context.Background(), oldCfg, newCfg)
	assert.NotNil(t, err)
	var unavailable *EKMSKeyUnavailable
	assert.True(t, errors.As(err, &unavailable))
	assert.Equal(t, oldCfg.KeyID, unavailable.KeyID)

	after, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)
	assert.Equal(t, before, after)
}

func TestRotateKMSKeyFailsIfNewCMKRejectsEncrypt(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	newCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}
	oldClient := &fakeKMSClient{}
	newClient := &fakeKMSClient{revoked: map[string]bool{newCfg.KeyID: true}}

	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = stubClientForKeyID(oldCfg.KeyID, oldClient, newClient)

	_, err := kmsInitKey(context.Background(), oldCfg)
	assert.Nil(t, err)
	before, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)

	err = RotateKMSKey(context.Background(), oldCfg, newCfg)
	assert.NotNil(t, err)

	after, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)
	assert.Equal(t, before, after)
}

func TestRotateKMSKeyDetectsRoundTripMismatch(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	newCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}
	oldClient := &fakeKMSClient{}
	newClient := &brokenRoundTripKMSClient{inner: &fakeKMSClient{}}

	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = stubClientForKeyID(oldCfg.KeyID, oldClient, newClient)

	_, err := kmsInitKey(context.Background(), oldCfg)
	assert.Nil(t, err)
	before, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)

	err = RotateKMSKey(context.Background(), oldCfg, newCfg)
	assert.NotNil(t, err)

	after, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	assert.Nil(t, err)
	assert.Equal(t, before, after)
}

func TestRotateKMSKeyErrorsWhenNothingToRotate(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	newCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}

	assert.NotNil(t, RotateKMSKey(context.Background(), oldCfg, newCfg))
}

func TestRotateKMSKeyValidatesNewConfig(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}

	assert.NotNil(t, RotateKMSKey(context.Background(), oldCfg, nil))
	assert.NotNil(t, RotateKMSKey(context.Background(), oldCfg, &KMSConfig{Provider: "aws-kms", Region: "us-east-1"}))
}

// TestKmsOpenKeyWarnsOnKeyIDMismatch asserts that kmsOpenKey still succeeds
// (Decrypt doesn't care what --kms-config currently specifies) when the
// wrapped file's recorded KeyID has drifted from the configured one — it
// only logs a warning, which isn't asserted here.
func TestKmsOpenKeyWarnsOnKeyIDMismatch(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	driftedCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}
	client := &fakeKMSClient{}

	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = func(_ context.Context, _ *KMSConfig) (kmsClient, error) { return client, nil }

	plaintext, err := kmsInitKey(context.Background(), oldCfg)
	assert.Nil(t, err)

	reopened, err := kmsOpenKey(context.Background(), driftedCfg)
	assert.Nil(t, err)
	assert.Equal(t, plaintext, reopened)
}

// --- where the keyring key may be sent ---------------------------

func TestKMSConfigValidateRefusesAnUnknownProviderAndAnInsecureEndpoint(t *testing.T) {
	ok := func(provider, endpoint string) error {
		return (&KMSConfig{Provider: provider, Region: "r", KeyID: "k", Endpoint: endpoint}).Validate()
	}
	assert.NoError(t, ok("aws-kms", ""), "the default endpoint")
	assert.NoError(t, ok("aws-kms", "https://kms.eu-west-1.amazonaws.com"))
	assert.NoError(t, ok("aws-kms", "http://localhost:4566"), "a local emulator")
	assert.NoError(t, ok("aws-kms", "http://127.0.0.1:4566"))
	assert.NoError(t, ok("aws-kms", "http://[::1]:4566"))

	assert.Error(t, ok("gcp-kms", ""), "a provider that is not supported was never compared")
	assert.Error(t, ok("", ""))
	assert.ErrorContains(t, ok("aws-kms", "http://kms.internal:4566"), "plain http")
	assert.Error(t, ok("aws-kms", "http://10.0.0.5:4566"))
	assert.Error(t, ok("aws-kms", "ftp://kms.example"), "only https")
	assert.Error(t, ok("aws-kms", "kms.example:443"), "not a URL with a host")
	assert.Error(t, ok("aws-kms", "http://localhost.evil.example"), "only localhost itself is local")
}

func TestTheRealKMSClientIsNotBuiltForAnInsecureConfig(t *testing.T) {
	_, err := newKMSClientFn(context.Background(), &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "k", Endpoint: "http://kms.internal"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "plain http")
}

func TestRotateKMSKeyRejectsANilOldConfig(t *testing.T) {
	kmsTestSetup(t)
	var err error
	assert.NotPanics(t, func() {
		err = RotateKMSKey(context.Background(), nil, &KMSConfig{Provider: "aws-kms", Region: "r", KeyID: "new"})
	})
	assert.ErrorContains(t, err, "old KMS config is required")
}

const (
	l4KeyOne = "arn:aws:kms:eu-west-1:111122223333:key/one"
	l4KeyTwo = "arn:aws:kms:eu-west-1:111122223333:key/two"
)

func l4Config(keyID string) *KMSConfig {
	return &KMSConfig{Provider: "aws-kms", Region: "eu-west-1", KeyID: keyID}
}

// writeL4Wrapped puts a wrapped-key file in KeyPath whose ciphertext the fake made
// under madeUnder with encCtx, and which claims to be wrapped by claims at version.
func writeL4Wrapped(t *testing.T, client *fakeKMSClient, madeUnder, claims string, encCtx map[string]string, version int) {
	t.Helper()
	ct, err := client.Encrypt(context.Background(), madeUnder, make([]byte, keyLength), encCtx)
	require.NoError(t, err)
	require.NoError(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "aws-kms", KeyID: claims, Ciphertext: ct, Version: version}, true))
}

// The keyring key is wrapped with an encryption context, and the wrapped-key file says so.
func TestTheKeyringKeyIsWrappedWithAnEncryptionContext(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	cfg := l4Config(l4KeyOne)

	key, err := kmsInitKey(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, kmsWrappedKeyVersion, readWrappedKMSKey(t).Version)

	opened, err := kmsOpenKey(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, key, opened)
}

// Without the context, any ciphertext this principal could decrypt under the same KMS
// key, made for something else, unwrapped as the keyring key.
func TestACiphertextMadeWithoutTheContextIsNotTheKeyringKey(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyOne, l4KeyOne, nil, kmsWrappedKeyVersion)

	_, err := kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	assert.ErrorContains(t, err, "encryption context does not match")
}

// The file names the key that wrapped the keyring key, and the unwrap now holds KMS to it.
func TestACiphertextMadeUnderAnotherKeyThanTheFileNamesIsRefused(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyTwo, l4KeyOne, kmsEncryptionContext(), kmsWrappedKeyVersion)

	_, err := kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	assert.ErrorContains(t, err, "was made under key")
}

// An alias is repointed to rotate it, and the ciphertext then names the key it points to.
func TestAnAliasIsNotHeldToTheKeyItOnceNamed(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyTwo, "alias/kv", kmsEncryptionContext(), kmsWrappedKeyVersion)

	_, err := kmsOpenKey(context.Background(), l4Config("alias/kv"))
	assert.NoError(t, err, "the alias now points at the key the ciphertext was made under")
}

// A file from before the context is opened as it was wrapped, and rotation writes it again
// with one.
func TestAFileFromBeforeTheContextStillOpensAndRotationUpgradesIt(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyOne, l4KeyOne, nil, 0)
	require.Zero(t, readWrappedKMSKey(t).Version)

	before, err := kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	require.NoError(t, err)

	require.NoError(t, RotateKMSKey(context.Background(), l4Config(l4KeyOne), l4Config(l4KeyTwo)))
	assert.Equal(t, kmsWrappedKeyVersion, readWrappedKMSKey(t).Version)
	after, err := kmsOpenKey(context.Background(), l4Config(l4KeyTwo))
	require.NoError(t, err)
	assert.Equal(t, before, after, "the keyring key itself is not changed")
}

func TestAWrappedKeyFileForAnotherProviderOrANewerVersionIsRefused(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	ct, err := client.Encrypt(context.Background(), l4KeyOne, make([]byte, keyLength), kmsEncryptionContext())
	require.NoError(t, err)

	require.NoError(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "other-kms", KeyID: l4KeyOne, Ciphertext: ct, Version: kmsWrappedKeyVersion}, true))
	_, err = kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	assert.ErrorContains(t, err, fmt.Sprintf("provider %q", "other-kms"))

	require.NoError(t, writeKMSWrappedKeyAtomic(kmsWrappedKey{Provider: "aws-kms", KeyID: l4KeyOne, Ciphertext: ct, Version: kmsWrappedKeyVersion + 1}, true))
	_, err = kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	assert.ErrorContains(t, err, "newer than this program understands")
}

// --- the KMS key pin does not depend on the file alone ---

// The file said which key KMS must hold the ciphertext to, and a file edited to say nothing
// turned the check off.
func TestABlankKeyIDInTheWrappedKeyFileStillPinsToTheConfiguredKey(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyTwo, "", kmsEncryptionContext(), kmsWrappedKeyVersion)

	_, err := kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	assert.ErrorContains(t, err, "was made under key", "it was unwrapped, whatever key it was made under")

	writeL4Wrapped(t, client, l4KeyOne, "", kmsEncryptionContext(), kmsWrappedKeyVersion)
	_, err = kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	assert.NoError(t, err, "and the right key still opens")
}

// A copy of the store opened in another region, against that region's replica of a
// multi-Region key: KMS refuses the primary's ARN there, and the configuration names the
// replica's.
func TestAMultiRegionReplicaKeyOpensTheKeyringKeyThroughTheConfiguration(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	const primary = "arn:aws:kms:eu-west-1:111122223333:key/mrk-abc"
	const replica = "arn:aws:kms:us-east-1:111122223333:key/mrk-abc"
	writeL4Wrapped(t, client, replica, primary, kmsEncryptionContext(), kmsWrappedKeyVersion)

	_, err := kmsOpenKey(context.Background(), &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: replica})
	assert.NoError(t, err)

	// The configuration is not a way round the pin to some third key.
	_, err = kmsOpenKey(context.Background(), &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: l4KeyTwo})
	assert.Error(t, err)
}

// Opening the file from before the context does not write: rewriting it at start-up raced
// RotateKMSKey, and a start that had read the file under key A put its re-wrap back over a
// rotation to B. It warns, and rotation onto the same key is how it is done.
func TestAFileFromBeforeTheContextIsNotRewrittenWhenItIsOpened(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyOne, l4KeyOne, nil, 0)
	before, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	require.NoError(t, err)
	var logs strings.Builder
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	opened, err := kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	require.NoError(t, err)

	after, err := os.ReadFile(path.Join(KeyPath, kmsWrappedKeyFile))
	require.NoError(t, err)
	assert.Equal(t, before, after, "the file was not touched")
	assert.Contains(t, logs.String(), "wrapped without an encryption context")
	assert.Contains(t, logs.String(), "RotateKMSKey")

	require.NoError(t, RotateKMSKey(context.Background(), l4Config(l4KeyOne), l4Config(l4KeyOne)))
	assert.Equal(t, kmsWrappedKeyVersion, readWrappedKMSKey(t).Version, "rotating onto the same key writes it with the context")
	again, err := kmsOpenKey(context.Background(), l4Config(l4KeyOne))
	require.NoError(t, err)
	assert.Equal(t, opened, again, "the keyring key itself is not changed")
}

func TestRequireContextRefusesAFileFromBeforeIt(t *testing.T) {
	kmsTestSetup(t)
	client := &fakeKMSClient{}
	stubKMS(t, client)
	writeL4Wrapped(t, client, l4KeyOne, l4KeyOne, nil, 0)
	cfg := l4Config(l4KeyOne)
	cfg.RequireContext = true

	_, err := kmsOpenKey(context.Background(), cfg)
	assert.ErrorContains(t, err, "require_context")
	assert.Zero(t, readWrappedKMSKey(t).Version, "and nothing was rewritten")

	writeL4Wrapped(t, client, l4KeyOne, l4KeyOne, kmsEncryptionContext(), kmsWrappedKeyVersion)
	_, err = kmsOpenKey(context.Background(), cfg)
	assert.NoError(t, err)
}

// --- kmsInitKey checks that what KMS wrapped unwraps ---

// encryptOnlyKMSClient is a policy that allows kms:Encrypt and not kms:Decrypt, a realistic IAM mistake.
type encryptOnlyKMSClient struct {
	inner kmsClient
}

func (e *encryptOnlyKMSClient) Encrypt(ctx context.Context, keyID string, plaintext []byte, encCtx map[string]string) ([]byte, error) {
	return e.inner.Encrypt(ctx, keyID, plaintext, encCtx)
}

func (e *encryptOnlyKMSClient) Decrypt(context.Context, string, []byte, map[string]string) ([]byte, error) {
	return nil, errors.New("AccessDeniedException: not authorized to perform kms:Decrypt")
}

// junkKMSClient returns an empty ciphertext from Encrypt with no error, as a misbehaving endpoint might.
type junkKMSClient struct{}

func (junkKMSClient) Encrypt(context.Context, string, []byte, map[string]string) ([]byte, error) {
	return []byte{}, nil
}

func (junkKMSClient) Decrypt(context.Context, string, []byte, map[string]string) ([]byte, error) {
	return nil, errors.New("InvalidCiphertextException")
}

func TestKMSInitKeyRefusesWhenWhatKMSWrappedDoesNotUnwrap(t *testing.T) {
	cfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "cmk"}
	for name, c := range map[string]struct {
		client kmsClient
		errHas string
	}{
		"a policy that allows Encrypt and not Decrypt": {&encryptOnlyKMSClient{inner: &fakeKMSClient{}}, "kms:Decrypt"},
		"an empty ciphertext":                          {junkKMSClient{}, "round-trip"},
		"a wrong plaintext back":                       {&brokenRoundTripKMSClient{inner: &fakeKMSClient{}}, "does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			kmsTestSetup(t)
			origFn := newKMSClientFn
			defer func() { newKMSClientFn = origFn }()
			newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return c.client, nil }

			key, err := kmsInitKey(context.Background(), cfg)

			require.Error(t, err)
			assert.ErrorContains(t, err, c.errHas)
			assert.Nil(t, key, "no key is handed out for a keyring to be created under")
			_, statErr := os.Stat(path.Join(KeyPath, kmsWrappedKeyFile))
			assert.True(t, os.IsNotExist(statErr), "and nothing is written: the next start is a first start again, not one that cannot open its keyring")
		})
	}
}

func TestKMSInitKeyStillWorksAndWhatItWritesOpens(t *testing.T) {
	kmsTestSetup(t)
	cfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "cmk"}
	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return &fakeKMSClient{}, nil }

	key, err := kmsInitKey(context.Background(), cfg)
	require.NoError(t, err)
	opened, err := kmsOpenKey(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, key, opened)
}

// --- the directory of a committed key file is synced, and a failure to is not ignored ---

// failSyncDir makes the directory sync fail with err for the length of the test.
func failSyncDir(t *testing.T, err error) {
	t.Helper()
	orig := syncDir
	syncDir = func(string) error { return err }
	t.Cleanup(func() { syncDir = orig })
}

// The rotation document says the old KMS key may be retired once RotateKMSKey returns nil. A rename that was
// lost to a power cut brings the old file back, so a rotation whose directory could not be synced does not
// say it succeeded.
func TestRotateKMSKeyIsNotReportedAsDoneWhenTheDirectoryCouldNotBeSynced(t *testing.T) {
	kmsTestSetup(t)
	oldCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "old-cmk"}
	newCfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "new-cmk"}
	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = stubClientForKeyID(oldCfg.KeyID, &fakeKMSClient{}, &fakeKMSClient{})
	_, err := kmsInitKey(context.Background(), oldCfg)
	require.NoError(t, err)

	failSyncDir(t, errors.New("input/output error"))
	err = RotateKMSKey(context.Background(), oldCfg, newCfg)

	require.Error(t, err)
	assert.ErrorContains(t, err, "do not retire the KMS key it replaces")
	assert.ErrorContains(t, err, "input/output error")
}

func TestKMSInitKeyFailsWhenTheDirectoryCouldNotBeSynced(t *testing.T) {
	kmsTestSetup(t)
	cfg := &KMSConfig{Provider: "aws-kms", Region: "us-east-1", KeyID: "cmk"}
	origFn := newKMSClientFn
	defer func() { newKMSClientFn = origFn }()
	newKMSClientFn = func(context.Context, *KMSConfig) (kmsClient, error) { return &fakeKMSClient{}, nil }
	failSyncDir(t, errors.New("input/output error"))

	key, err := kmsInitKey(context.Background(), cfg)

	require.Error(t, err)
	assert.Nil(t, key, "no key is handed out for a keyring to be created under")
}

func TestWritingAKeyPairFailsWhenTheDirectoryCouldNotBeSynced(t *testing.T) {
	dir := t.TempDir()
	failSyncDir(t, errors.New("input/output error"))
	priv, pub := []byte("-----BEGIN TEST PRIVATE KEY-----"), []byte("-----BEGIN TEST PUBLIC KEY-----")

	err := writeToStorage(priv, pub, dir)

	require.Error(t, err)
	assert.ErrorContains(t, err, "syncing")
}

// What the file system cannot do is not a failure, and a directory that can be written but not opened is
// said once and passed; a plain directory syncs.
func TestSyncDirPassesWhatTheFileSystemCannotDoAndReportsTheRest(t *testing.T) {
	assert.NoError(t, syncDir(t.TempDir()), "an ordinary directory")
	assert.Error(t, syncDir(filepath.Join(t.TempDir(), "absent")), "one that is not there is a real failure")

	// The classification is the shared one (filecheck.DirSyncUnsupported; R13-N5): EBADF and ENOTTY, which odd
	// FUSE, SMB and 9p mounts answer with, are among what is passed, and EIO is not.
	for _, err := range []error{syscall.EINVAL, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.EBADF, syscall.ENOTTY, errors.ErrUnsupported, fmt.Errorf("wrapped: %w", syscall.EINVAL)} {
		assert.True(t, syncUnsupported(err), "%v", err)
	}
	for _, err := range []error{syscall.EIO, syscall.ENOSPC, errors.New("other")} {
		assert.False(t, syncUnsupported(err), "%v", err)
	}
}

// --- an empty secret file is refused, not treated as no secret ---------

func TestKeyringSecretFileThatIsEmptyIsAnError(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"empty": "", "spaces": "   \n\t\n"} {
		fPath := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(fPath, []byte(content), 0o600))
		t.Setenv(keyringSecretFileEnvVar, fPath)
		t.Setenv(keyringSecretEnvVar, "")

		secret, err := keyringSecret()
		require.Error(t, err, name)
		assert.Empty(t, secret)
		assert.Contains(t, err.Error(), "empty", "a secrets mount that is not populated yet must stop the start, not silently drop the secret")
	}
}

func TestKeyringSecretFileWithContentIsTrimmedAndUsed(t *testing.T) {
	fPath := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(fPath, []byte("  s3cret \n"), 0o600))
	t.Setenv(keyringSecretFileEnvVar, fPath)

	secret, err := keyringSecret()
	require.NoError(t, err)
	assert.Equal(t, "s3cret", secret)
}

func TestKeyringSecretUnsetStillMeansNoSecret(t *testing.T) {
	t.Setenv(keyringSecretFileEnvVar, "")
	t.Setenv(keyringSecretEnvVar, "")
	secret, err := keyringSecret()
	require.NoError(t, err)
	assert.Empty(t, secret)

	t.Setenv(keyringSecretFileEnvVar, filepath.Join(t.TempDir(), "missing"))
	_, err = keyringSecret()
	assert.Error(t, err, "a file that cannot be read is an error, as before")
}
