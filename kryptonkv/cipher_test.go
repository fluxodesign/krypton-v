package kryptonkv

import (
	"log"
	"os"
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	alternateDir = "./test-alternate" // under testRoot once TestMain has run (db_test.go)
)

func cipherSetup() func() {
	var err error
	KeyPath = alternateDir
	return func() {
		err = os.RemoveAll(alternateDir)
		if err != nil {
			log.Println("error removing test alternate directory")
		}
	}
}

func TestGenKeypair(t *testing.T) {
	defer cipherSetup()()
	privatePath := path.Join(alternateDir, privateFile)
	publicPath := path.Join(alternateDir, publicFile)
	assert.Nil(t, genKeypair(true))
	info, err := os.Stat(privatePath)
	assert.Nil(t, err)
	fMode := info.Mode()
	assert.True(t, fMode&os.FileMode(0600) != 0)
	info, err = os.Stat(publicPath)
	assert.Nil(t, err)
	fMode = info.Mode()
	assert.True(t, fMode&os.FileMode(0644) != 0)
}

func TestGenKeypairAlreadyExists(t *testing.T) {
	defer cipherSetup()()
	privatePath := path.Join(alternateDir, privateFile)
	publicPath := path.Join(alternateDir, publicFile)
	assert.Nil(t, genKeypair(true))
	_, err := os.Stat(privatePath)
	assert.Nil(t, err)
	_, err = os.Stat(publicPath)
	assert.Nil(t, err)
	// second try - overwriting
	assert.Nil(t, genKeypair(true))
	files, err := os.ReadDir(alternateDir)
	assert.Equal(t, 4, len(files))
}

func TestCheckPrivateAndPublicKeys(t *testing.T) {
	defer cipherSetup()()
	assert.Nil(t, genKeypair(true))
	privateKey, publicKey, err := readFromStorage(alternateDir)
	assert.Nil(t, err)
	assert.NotNil(t, privateKey)
	assert.NotNil(t, publicKey)
	assert.True(t, privateKey.PublicKey.Equal(publicKey))
}

// the startup self-test signs with the private key and verifies with the
// public one, and finds a public key that is not the private key's.
func TestKeyPairSelfTestSignsAndVerifiesAndFindsAMismatchedPair(t *testing.T) {
	defer cipherSetup()()
	assert.Nil(t, genKeypair(true))
	verified, err := signWithKeyPair([]byte("Hello,World! This is me!"))
	require.NoError(t, err)
	assert.True(t, verified)

	// Another pair's public key beside this private key.
	other := t.TempDir()
	prev := KeyPath
	KeyPath = other
	require.Nil(t, genKeypair(true))
	KeyPath = prev
	otherPub, err := os.ReadFile(path.Join(other, publicFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path.Join(KeyPath, publicFile), otherPub, 0o644))
	verified, err = signWithKeyPair([]byte("x"))
	require.NoError(t, err)
	assert.False(t, verified, "a public key that is not the private key's does not verify")
	assert.NotNil(t, validateEncryptionCapability())

	require.NoError(t, os.Remove(path.Join(KeyPath, privateFile)))
	_, err = signWithKeyPair([]byte("x"))
	assert.Error(t, err)
}

func TestHashFile(t *testing.T) {
	defer cipherSetup()()
	assert.Nil(t, genKeypair(true))
	privatePath := path.Join(alternateDir, privateFile)
	publicPath := path.Join(alternateDir, publicFile)
	hash, err := hashFile(privatePath)
	assert.Nil(t, err)
	assert.NotNil(t, hash)
	secondHash, err := hashFile(privatePath)
	assert.Nil(t, err)
	assert.NotNil(t, secondHash)
	assert.Equal(t, hash, secondHash)
	hash, err = hashFile(publicPath)
	assert.Nil(t, err)
	assert.NotNil(t, hash)
	secondHash, err = hashFile(publicPath)
	assert.Nil(t, err)
	assert.NotNil(t, secondHash)
	assert.Equal(t, hash, secondHash)
}

func TestKeyringSecretEmptyByDefault(t *testing.T) {
	t.Setenv(keyringSecretEnvVar, "")
	t.Setenv(keyringSecretFileEnvVar, "")
	secret, err := keyringSecret()
	assert.Nil(t, err)
	assert.Equal(t, "", secret)
}

func TestKeyringSecretFallsBackToEnvVar(t *testing.T) {
	t.Setenv(keyringSecretFileEnvVar, "")
	t.Setenv(keyringSecretEnvVar, "env-secret")
	secret, err := keyringSecret()
	assert.Nil(t, err)
	assert.Equal(t, "env-secret", secret)
}

func TestKeyringSecretPrefersFileOverEnvVar(t *testing.T) {
	dir := t.TempDir()
	secretFile := path.Join(dir, "secret")
	assert.Nil(t, os.WriteFile(secretFile, []byte("  file-secret\n"), 0600))
	t.Setenv(keyringSecretFileEnvVar, secretFile)
	t.Setenv(keyringSecretEnvVar, "env-secret")
	secret, err := keyringSecret()
	assert.Nil(t, err)
	assert.Equal(t, "file-secret", secret)
}

func TestKeyringSecretFileReadError(t *testing.T) {
	t.Setenv(keyringSecretFileEnvVar, path.Join(t.TempDir(), "does-not-exist"))
	secret, err := keyringSecret()
	assert.NotNil(t, err)
	assert.Equal(t, "", secret)
}

func TestDeriveKeyringKeyEmptySecretMatchesLegacy(t *testing.T) {
	defer cipherSetup()()
	assert.Nil(t, genKeypair(true))
	privatePath := path.Join(alternateDir, privateFile)
	hash, err := hashFile(privatePath)
	assert.Nil(t, err)
	legacyKey, err := deriveKeyFromHash(hash)
	assert.Nil(t, err)

	key, err := deriveKeyringKey(legacyKey, "")
	assert.Nil(t, err)
	assert.Equal(t, legacyKey, key)
}

func TestDeriveKeyringKeyWithSecretDiffersFromLegacy(t *testing.T) {
	legacyKey := make([]byte, keyLength)
	for i := range legacyKey {
		legacyKey[i] = byte(i)
	}
	key, err := deriveKeyringKey(legacyKey, "some-secret")
	assert.Nil(t, err)
	assert.Equal(t, keyLength, len(key))
	assert.NotEqual(t, legacyKey, key)
}

func TestDeriveKeyringKeyDeterministic(t *testing.T) {
	legacyKey := make([]byte, keyLength)
	for i := range legacyKey {
		legacyKey[i] = byte(i)
	}
	first, err := deriveKeyringKey(legacyKey, "some-secret")
	assert.Nil(t, err)
	second, err := deriveKeyringKey(legacyKey, "some-secret")
	assert.Nil(t, err)
	assert.Equal(t, first, second)
}

func TestDeriveKeyringKeySecretIsNecessary(t *testing.T) {
	legacyKey := make([]byte, keyLength)
	for i := range legacyKey {
		legacyKey[i] = byte(i)
	}
	keyA, err := deriveKeyringKey(legacyKey, "secret-a")
	assert.Nil(t, err)
	keyB, err := deriveKeyringKey(legacyKey, "secret-b")
	assert.Nil(t, err)
	assert.NotEqual(t, keyA, keyB)
}

// The file form of the operator secret was trimmed and the environment form was not, so the same secret moved
// from one to the other (with a newline on it) derived another key and the keyring could not be opened.
func TestKeyringSecretEnvVarIsTrimmedLikeTheFile(t *testing.T) {
	t.Setenv(keyringSecretFileEnvVar, "")
	t.Setenv(keyringSecretEnvVar, "  env-secret\n")
	secret, legacy, err := keyringSecrets()
	assert.Nil(t, err)
	assert.Equal(t, "env-secret", secret)
	assert.Equal(t, "  env-secret\n", legacy, "what it was, for a keyring an earlier version keyed with it")

	secretFile := path.Join(t.TempDir(), "secret")
	assert.Nil(t, os.WriteFile(secretFile, []byte("env-secret\n"), 0600))
	t.Setenv(keyringSecretEnvVar, "")
	t.Setenv(keyringSecretFileEnvVar, secretFile)
	fromFile, fileLegacy, err := keyringSecrets()
	assert.Nil(t, err)
	assert.Equal(t, secret, fromFile, "the same secret from the variable and from a file is one secret")
	assert.Empty(t, fileLegacy)

	// Nothing to fall back to when there is nothing to trim, and a value of only whitespace is not turned
	// into "no secret" on a keyring that has one.
	t.Setenv(keyringSecretFileEnvVar, "")
	for _, v := range []string{"plain", "   ", "\n"} {
		t.Setenv(keyringSecretEnvVar, v)
		s, l, err := keyringSecrets()
		assert.Nil(t, err)
		assert.Equal(t, v, s)
		assert.Empty(t, l)
	}
}
