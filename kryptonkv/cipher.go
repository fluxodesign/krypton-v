package kryptonkv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/fluxodesign/krypton-v/internal/filecheck"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

var (
	privateFile = "cvc-key.pem"
	publicFile  = "cvc-public.pem"
)

// Env vars resolving the optional operator secret used to harden the
// keyring key (see deriveKeyringKey). KV_KEYRING_SECRET_FILE takes
// precedence over KV_KEYRING_SECRET when both are set.
const (
	keyringSecretFileEnvVar = "KV_KEYRING_SECRET_FILE"
	keyringSecretEnvVar     = "KV_KEYRING_SECRET"
	keyringHKDFInfo         = "kv-keyring-v1"
)

// errPEMKeyExists is returned by initKeyDb when KeyPath already holds a
// private key but there is no keyring to go with it.
var errPEMKeyExists = errors.New("private key already exists")

// genKeypair writes a new keypair to KeyPath. With overwrite an existing pair is
// renamed aside first; without it an existing private key is an error
// (errPEMKeyExists), and of several processes first-running on one fresh path
// exactly one creates the key. Startup must pass false (review round 4, A5):
// with true, the rename-aside step precedes the exclusive publish, so a second
// instance could move the winner's key away and install its own.
func genKeypair(overwrite bool) error {
	curve := elliptic.P384()
	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		log.Printf("Error generating keypair: %v", err)
		return err
	}
	public := &private.PublicKey
	strPrivate, strPublic := encode(private, public)
	err = writeToStorage(strPrivate, strPublic, KeyPath, overwrite)
	return err
}

func encode(privateKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey) ([]byte, []byte) {
	x509Encoded, _ := x509.MarshalECPrivateKey(privateKey)
	pemEncoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x509Encoded})
	x509EncodePub, _ := x509.MarshalPKIXPublicKey(publicKey)
	pemEncodedPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: x509EncodePub})
	return pemEncoded, pemEncodedPub
}

// decodePrivate parses a PEM-encoded EC private key. A damaged or truncated file
// is an error, not a nil-pointer dereference: the callers include the startup
// self-test, which used to panic the whole process on one.
func decodePrivate(pemEncoded []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemEncoded)
	if block == nil {
		return nil, errors.New("private key file is not valid PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}
	return key, nil
}

// decodePublic parses a PEM-encoded EC public key, with the same guarantees.
func decodePublic(pemEncoded []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(pemEncoded)
	if block == nil {
		return nil, errors.New("public key file is not valid PEM")
	}
	generic, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}
	pub, ok := generic.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not an EC key")
	}
	return pub, nil
}

func writeToStorage(privateKey []byte, publicKey []byte, targetDir string, overwrite ...bool) error {
	privatePath := path.Join(targetDir, privateFile)
	publicPath := path.Join(targetDir, publicFile)
	shouldOverwrite := false
	if len(overwrite) > 0 {
		shouldOverwrite = overwrite[0]
	}
	if _, err := os.Stat(targetDir); os.IsNotExist(err) {
		err = os.MkdirAll(targetDir, 0700)
		if err != nil {
			return err
		}
	}
	_, errPrivate := os.Stat(privatePath)
	_, errPublic := os.Stat(publicPath)
	if errPrivate == nil || errPublic == nil {
		if !shouldOverwrite {
			if errPrivate == nil {
				return fmt.Errorf("%w at %s", errPEMKeyExists, privatePath)
			}
			// Only a public key: it is derived from the private one, so it is
			// replaced below rather than blocking the first run.
		} else {
			// not really overwriting a file: rename whichever exists aside. (A lone
			// public key, left by a first run that stopped after writing it, has no
			// private key to rename.)
			stamp := "." + strconv.FormatInt(time.Now().Unix(), 10)
			if errPrivate == nil {
				if err := os.Rename(privatePath, privatePath+stamp); err != nil {
					return err
				}
			}
			if errPublic == nil {
				if err := os.Rename(publicPath, publicPath+stamp); err != nil {
					return err
				}
			}
		}
	}
	// Each file is written to a temp name, fsynced, then put in place, and the
	// directory is synced after: os.WriteFile alone can leave an empty or
	// truncated key after a power loss, and the keyring key is derived from this
	// file's bytes, so a damaged copy makes lock.db permanently unopenable.
	//
	// The private key goes first, and exclusively: it is the file everything
	// keys off, and publishing it with a hard link (which fails if the name is
	// taken) means that of two instances first-running on the same fresh path,
	// exactly one wins and the other fails instead of replacing the winner's key.
	// The public key is only ever derived from it, so one missing after a crash
	// between the two writes is simply written again (see readFromStorage); the
	// reverse order left a lone public key that stopped every later start.
	if err := writeFileAtomicExclusive(privatePath, privateKey, 0600); err != nil {
		return err
	}
	if err := writeFileAtomic(publicPath, publicKey, 0644); err != nil {
		return err
	}
	if err := syncDir(targetDir); err != nil {
		return fmt.Errorf("syncing %s after writing the key pair: %w", targetDir, err)
	}
	return nil
}

// writeFileAtomicExclusive is writeFileAtomic that fails with errPEMKeyExists
// instead of replacing name if it already exists.
func writeFileAtomicExclusive(name string, data []byte, perm os.FileMode) error {
	suffix, err := randomValues(8)
	if err != nil {
		return err
	}
	tmp := name + ".tmp-" + string(suffix)
	if err := writeFileSynced(tmp, data, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := linkFile(tmp, name); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w at %s: another process created it first", errPEMKeyExists, name)
		}
		// The filesystem may not support hard links (some FUSE, SMB and vfat
		// mounts), and key creation used to abort on that. Fall back to a rename
		// that takes a lock first, as writeKMSWrappedKeyAtomic does (G-N8). Only for a
		// failure that says links are unsupported: any other is reported as it is
		// (review round 7, R7-L22).
		if !linkUnsupported(err) {
			return fmt.Errorf("publishing %s: %w", name, err)
		}
		existed, rErr := renameIfAbsent(tmp, name)
		if existed {
			return fmt.Errorf("%w at %s: another process created it first", errPEMKeyExists, name)
		}
		if rErr != nil {
			return fmt.Errorf("publishing %s (hard link failed: %v): %w", name, err, rErr)
		}
	}
	return nil
}

// linkUnsupported reports whether err is how a filesystem says it cannot make hard
// links (vfat and SMB answer EPERM, FUSE ENOSYS or EOPNOTSUPP, a mount boundary
// EXDEV), as opposed to a failure that has nothing to do with them.
func linkUnsupported(err error) bool {
	for _, errno := range []error{syscall.EPERM, syscall.ENOSYS, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.EXDEV} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// renameIfAbsent moves tmp to name unless name exists, for a filesystem with no
// hard links to make that atomic. Two processes first-running on one path could
// both pass a stat and both rename, the second replacing the first's key, and with
// it the one the keyring was already encrypted under. So the check and the rename
// are made under a lock file, which is created exclusively: of the processes that
// reach it, one publishes, and the rest are told the key exists (existed). A lock
// left by a crash is taken over after a minute.
//
// A takeover never removes a file it did not make. It used to remove the stale lock
// and create its own, and a process that had judged the lock stale before another
// took it over removed that one's fresh lock: both then held a lock, both found the
// key absent and both renamed, each told it published, and the name held only the
// last of two different keys (review round 8, L18). Now a lock has a generation, in
// its name (see lockFileName), and the lock is the highest generation there is. A
// process that finds it stale creates the next one, exclusively, so that of all that
// found the same one stale exactly one succeeds and the rest find a fresh lock; the
// owner removes its own and the stale ones below it when it is done.
func renameIfAbsent(tmp, name string) (existed bool, err error) {
	var mine int
	for attempt := 0; ; attempt++ {
		if attempt == maxLockAttempts {
			return false, fmt.Errorf("could not take the publishing lock for %s: it keeps changing", name)
		}
		gen, mod, found, err := currentLock(name)
		if err != nil {
			return false, err
		}
		if found && lockClock(path.Dir(name)).Sub(mod) <= lockStaleAfter {
			return true, nil // another process is publishing it now
		}
		next := 0
		if found {
			next = gen + 1
		}
		f, lockErr := os.OpenFile(lockFileName(name, next), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if lockErr == nil {
			_ = f.Close()
			mine = next
			break
		}
		if !errors.Is(lockErr, os.ErrExist) {
			return false, lockErr
		}
		// Another process made that one first. Look again: it is the lock now.
	}
	// Everything at or below the lock goes only once the name is published, by this
	// process or another. A rename that failed leaves the name absent, and the stale locks
	// below this one are then what a process that listed them earlier would make the next
	// generation of; with this one and those removed it would make a number that is free
	// again, as would one that found none and made generation 0, and both would hold a
	// lock at once (review round 9, R9-L7). With them left, both go for the same next
	// number and exactly one gets it.
	defer func() {
		if _, statErr := os.Stat(name); statErr == nil {
			removeLocks(name, mine)
		} else {
			_ = os.Remove(lockFileName(name, mine))
		}
	}()
	if _, statErr := os.Stat(name); statErr == nil {
		return true, nil
	}
	return false, os.Rename(tmp, name)
}

// lockClock is the time as the file system that holds dir keeps it, which is what a lock's
// modification time is measured in. On a local disk it is the clock of this machine; on an SMB
// or FUSE mount, which this scheme is for, the server's, and a server a minute behind made a
// live lock look stale, and one ahead made a dead owner's look fresh for as long as it was
// ahead (review round 9, R9-L7). It is read from a file made for the purpose, and is
// time.Now if that cannot be made. A var for a test.
var lockClock = func(dir string) time.Time {
	f, err := os.CreateTemp(dir, ".clock-")
	if err != nil {
		return time.Now()
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	info, err := f.Stat()
	if err != nil {
		return time.Now()
	}
	return info.ModTime()
}

const (
	// lockStaleAfter is how old a publishing lock is before it is taken to belong to a
	// process that died.
	lockStaleAfter = time.Minute
	// maxLockAttempts bounds the look-and-create loop of renameIfAbsent, which only goes
	// round again when another process has just made the lock it was about to.
	maxLockAttempts = 16
)

// lockFileName is the file of generation gen of name's publishing lock: name.publishing
// for generation 0, which is also the only name earlier versions used, and
// name.publishing.N for the later ones.
func lockFileName(name string, gen int) string {
	if gen == 0 {
		return name + ".publishing"
	}
	return name + ".publishing." + strconv.Itoa(gen)
}

// lockGenerations lists the generations of name's publishing lock that exist, with
// when each was last written.
func lockGenerations(name string) (map[int]time.Time, error) {
	entries, err := os.ReadDir(path.Dir(name))
	if err != nil {
		return nil, err
	}
	prefix := path.Base(name) + ".publishing"
	gens := make(map[int]time.Time)
	for _, e := range entries {
		n := e.Name()
		gen := -1
		switch {
		case n == prefix:
			gen = 0
		case strings.HasPrefix(n, prefix+"."):
			if g, convErr := strconv.Atoi(n[len(prefix)+1:]); convErr == nil && g > 0 {
				gen = g
			}
		}
		if gen < 0 {
			continue
		}
		if info, infoErr := e.Info(); infoErr == nil {
			gens[gen] = info.ModTime()
		}
	}
	return gens, nil
}

// currentLock is the lock of name, which is the highest generation there is, and when
// it was last written. found is false when there is none.
func currentLock(name string) (gen int, mod time.Time, found bool, err error) {
	gens, err := lockGenerations(name)
	if err != nil {
		return 0, time.Time{}, false, err
	}
	for g, m := range gens {
		if !found || g > gen {
			gen, mod, found = g, m, true
		}
	}
	return gen, mod, found, nil
}

// removeLocks removes generation gen of name's publishing lock, which the caller made,
// and every one below it, which are what earlier processes that died left. A higher
// one is somebody else's.
func removeLocks(name string, gen int) {
	gens, err := lockGenerations(name)
	if err != nil {
		_ = os.Remove(lockFileName(name, gen))
		return
	}
	for g := range gens {
		if g <= gen {
			_ = os.Remove(lockFileName(name, g))
		}
	}
	_ = os.Remove(lockFileName(name, gen))
}

// linkFile is os.Link; a var so a test can stand in for a filesystem without hard
// links.
var linkFile = os.Link

// writeFileAtomic writes data to a temp file beside name, fsyncs it, and renames
// it over name, so name is only ever absent, the old contents, or the complete
// new contents. The caller syncs the directory (see syncDir) once its set of
// renames is done.
func writeFileAtomic(name string, data []byte, perm os.FileMode) error {
	suffix, err := randomValues(8)
	if err != nil {
		return err
	}
	tmp := name + ".tmp-" + string(suffix)
	if err := writeFileSynced(tmp, data, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// syncDirDeniedOnce says once that a directory could not be opened to be synced.
var syncDirDeniedOnce sync.Once

// syncDir fsyncs a directory so renames and creations inside it survive a power failure, and says so when
// it could not (review round 13, R13-L11): it used to ignore every error, so a rename that was lost after a
// power cut brought the old file back, with the caller told that all was well. What the file system cannot
// do is not a failure of the write that was made and is passed, as the sentinel's state file does it
// (R12-L3): a directory that cannot be opened (a mode that allows renaming into it but not reading it),
// which is said once, and a file system that cannot sync a directory (EINVAL, ENOTSUP, EOPNOTSUPP, ENOSYS,
// which FUSE, SMB and the like answer). Any other error, a failed open or an I/O error, is returned. A var
// so a test can fail it.
var syncDir = func(dir string) (err error) {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if errors.Is(err, fs.ErrPermission) {
		syncDirDeniedOnce.Do(func() {
			log.Printf("WARNING: cannot open %s to sync it (%v): what was written to it is synced but not its directory entry", dir, err)
		})
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		// Keep an earlier error (a failed sync) rather than overwrite it with the close's.
		if closeErr := d.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("closing directory %s after sync: %w", dir, closeErr)
		}
	}()
	if err := d.Sync(); err != nil && !syncUnsupported(err) {
		return err
	}
	return nil
}

// syncUnsupported is whether err says the file system cannot sync a directory (see filecheck.DirSyncUnsupported).
func syncUnsupported(err error) bool { return filecheck.DirSyncUnsupported(err) }

func readFromStorage(targetDir string) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	privatePath := path.Join(targetDir, privateFile)
	if _, err := os.Stat(privatePath); os.IsNotExist(err) {
		return nil, nil, errors.New("private key does not exist")
	}
	publicPath := path.Join(targetDir, publicFile)
	privateBytes, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, nil, err
	}
	privKey, err := decodePrivate(privateBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", privatePath, err)
	}
	publicBytes, err := os.ReadFile(publicPath)
	if os.IsNotExist(err) {
		// The public key is derived from the private one, so a crash between
		// writing the two (private first) costs nothing: write it again.
		_, pub := encode(privKey, &privKey.PublicKey)
		if wErr := writeFileAtomic(publicPath, pub, 0644); wErr != nil {
			return nil, nil, fmt.Errorf("recreating %s: %w", publicPath, wErr)
		}
		return privKey, &privKey.PublicKey, nil
	}
	if err != nil {
		return nil, nil, err
	}
	pubKey, err := decodePublic(publicBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", publicPath, err)
	}
	return privKey, pubKey, nil
}

// signWithKeyPair signs message with the private key in KeyPath/cvc-key.pem and
// checks the signature against the public key beside it, so that a key pair that has
// been damaged, or a public key that does not belong to the private one, is found
// at startup. It is the startup self-test (validateEncryptionCapability) and is
// all the PEM is for besides the keyring key's derivation (see cipher.go). It was
// an ECIES round trip, which needed a third-party package linked into the server for
// this alone (review round 7, R7-L24). verified is false for a signature that does
// not verify; err is a failure to read the pair or to sign.
func signWithKeyPair(message []byte) (verified bool, err error) {
	priv, pub, err := readFromStorage(KeyPath)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(message)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		return false, err
	}
	return ecdsa.VerifyASN1(pub, sum[:], sig), nil
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func(file *os.File) {
		err := file.Close()
		if err != nil {
			log.Printf("Error closing file: %v", err)
		}
	}(file)
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	byteHash := hash.Sum(nil)
	strHash := hex.EncodeToString(byteHash)
	return strHash, nil
}

// deriveKeyFromHash generates a secure 32-byte key from hash bytes
func deriveKeyFromHash(hashStr string) ([]byte, error) {
	// Convert hex hash to bytes and take first 32 bytes for encryption key
	hashBytes, err := hex.DecodeString(hashStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hash: %w", err)
	}

	if len(hashBytes) < keyLength {
		return nil, errors.New("hash too short for encryption key")
	}

	return hashBytes[:keyLength], nil
}

// keyringSecret resolves the operator-supplied secret used to harden the
// keyring key: KV_KEYRING_SECRET_FILE takes precedence over
// KV_KEYRING_SECRET, and both are trimmed of surrounding whitespace (the
// environment form was used verbatim, so the same secret moved from the variable
// to a file with a trailing newline, or the other way, derived a different key
// and the keyring could not be opened: review round 15, R15-11); neither set
// returns "", nil, meaning deriveKeyringKey leaves the key unchanged.
func keyringSecret() (string, error) {
	secret, _, err := keyringSecrets()
	return secret, err
}

// keyringSecrets is keyringSecret and, for the one case where it matters, what
// the secret was before the environment form was trimmed. legacy is non-empty
// only when KV_KEYRING_SECRET is the source and has whitespace around the
// secret: a keyring made by an earlier version with such a value was keyed by
// it verbatim, so openKeyDb tries it if the trimmed one does not open the
// keyring. A value that is nothing but whitespace is not trimmed (it would
// become "no secret", on a keyring that has one); it is used as it always was.
func keyringSecrets() (secret, legacy string, err error) {
	if p := os.Getenv(keyringSecretFileEnvVar); p != "" {
		// Warn, never refuse, like every other secret file the servers read (see
		// filecheck): a secrets mount that is world-readable in a private directory
		// is a normal container deployment (review round 6, G-N12).
		filecheck.Warn(keyringSecretFileEnvVar, p)
		data, err := os.ReadFile(p)
		if err != nil {
			return "", "", fmt.Errorf("reading %s: %w", keyringSecretFileEnvVar, err)
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			// An empty secret means "no operator secret", which on a first run would
			// start the keyring protected by the PEM alone — the state this setting
			// exists to avoid. A file that is empty is almost always a secrets mount
			// that has not been populated yet, so refuse rather than carry on.
			return "", "", fmt.Errorf("%s=%s is empty (or only whitespace): refusing to start without the operator secret it is meant to hold", keyringSecretFileEnvVar, p)
		}
		return secret, "", nil
	}
	raw := os.Getenv(keyringSecretEnvVar)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == raw {
		return raw, "", nil
	}
	return trimmed, raw, nil
}

// deriveKeyringKey folds an optional operator secret into legacyKey (the
// PEM-hash-derived key from deriveKeyFromHash). When secret is empty, the
// result is byte-identical to legacyKey — a hard invariant, not
// best-effort, so that the default (unconfigured) behavior never changes.
// When secret is non-empty, HKDF-SHA256 runs over
// IKM = legacyKey || secret (concatenated, so the secret is folded into
// the input keying material rather than used only as an HKDF salt — this
// is what makes cvc-key.pem's hash alone insufficient to reproduce the
// key), salt = nil, info = keyringHKDFInfo, expanded to keyLength bytes.
func deriveKeyringKey(legacyKey []byte, secret string) ([]byte, error) {
	if secret == "" {
		return legacyKey, nil
	}
	ikm := make([]byte, 0, len(legacyKey)+len(secret))
	ikm = append(ikm, legacyKey...)
	ikm = append(ikm, secret...)
	defer zeroBytes(ikm) // review round 6, G-N12
	reader := hkdf.New(sha256.New, ikm, nil, []byte(keyringHKDFInfo))
	out := make([]byte, keyLength)
	if _, err := io.ReadFull(reader, out); err != nil {
		return nil, fmt.Errorf("HKDF-expanding keyring key: %w", err)
	}
	return out, nil
}

// --- operator-secret key derivation (review, Low) ----------------------------------

const (
	kdfFile = "cvc-kdf.json"
	// keyringHKDFInfoV2 labels the second derivation, which stretches the operator
	// secret with Argon2id first.
	keyringHKDFInfoV2 = "kv-keyring-v2"
)

// kdfParams record how a keyring's operator secret is stretched. They are kept
// beside the key material (KeyPath/cvc-kdf.json) because they are needed to open
// the keyring, and are not secret: the salt only has to be unique.
//
// The original derivation, deriveKeyringKey, is HKDF alone, which is fast: a weak
// passphrase can be tried at billions of guesses a second against lock.db plus
// the PEM. A keyring created with an operator secret now has Argon2id (memory
// hard) in front of it. A keyring created before this has no cvc-kdf.json and
// keeps the original derivation, so it still opens; loadKDFParams returning nil
// means exactly that.
type kdfParams struct {
	KDF       string `json:"kdf"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	Salt      string `json:"salt"` // base64
}

const kdfArgon2id = "argon2id"

// Upper bounds on what a cvc-kdf.json may ask of startup (review round 4, A8):
// the file is read before anything can check the key, so a damaged one would
// otherwise be able to request terabytes of memory or billions of passes. They
// are far above the defaults (64 MiB, 3 passes).
const (
	maxKDFMemoryKiB = 1 << 20 // 1 GiB
	maxKDFTime      = 100
)

func newKDFParams() (*kdfParams, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return &kdfParams{KDF: kdfArgon2id, Time: 3, MemoryKiB: 64 * 1024, Threads: 4, Salt: b64Encode(salt)}, nil
}

// loadKDFParams reads dir/cvc-kdf.json; (nil, nil) if there is none.
func loadKDFParams(dir string) (*kdfParams, error) {
	data, err := os.ReadFile(path.Join(dir, kdfFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p kdfParams
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", kdfFile, err)
	}
	if p.KDF != kdfArgon2id || p.Time == 0 || p.MemoryKiB == 0 || p.Threads == 0 {
		return nil, fmt.Errorf("%s names an unsupported key derivation", kdfFile)
	}
	if p.MemoryKiB > maxKDFMemoryKiB || p.Time > maxKDFTime {
		return nil, fmt.Errorf("%s asks for %d KiB of memory and %d passes, beyond the limits of %d KiB and %d: it is corrupt, or was not written by this program", kdfFile, p.MemoryKiB, p.Time, maxKDFMemoryKiB, maxKDFTime)
	}
	return &p, nil
}

func (p *kdfParams) save(dir string) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return writeFileAtomic(path.Join(dir, kdfFile), data, 0600)
}

// deriveKeyringKeyKDF is deriveKeyringKey with the operator secret stretched by
// p first. With no secret the result is legacyKey, as before; with no p (a
// keyring from before this existed) it is the original HKDF-only derivation.
func deriveKeyringKeyKDF(legacyKey []byte, secret string, p *kdfParams) ([]byte, error) {
	if secret == "" || p == nil {
		return deriveKeyringKey(legacyKey, secret)
	}
	salt, err := b64Decode(p.Salt)
	if err != nil {
		return nil, fmt.Errorf("decoding %s salt: %w", kdfFile, err)
	}
	stretched := argon2.IDKey([]byte(secret), salt, p.Time, p.MemoryKiB, p.Threads, keyLength)
	defer zeroBytes(stretched) // review round 6, G-N12
	ikm := make([]byte, 0, len(legacyKey)+len(stretched))
	ikm = append(ikm, legacyKey...)
	ikm = append(ikm, stretched...)
	defer zeroBytes(ikm)
	out := make([]byte, keyLength)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, nil, []byte(keyringHKDFInfoV2)), out); err != nil {
		return nil, fmt.Errorf("HKDF-expanding keyring key: %w", err)
	}
	return out, nil
}

// --- an interrupted first run (review, Low) ----------------------------------------

// initMarkerFile exists in KeyPath from just before the first run generates the
// private key until its keyring (lock.db) is in place. A process that dies in
// between leaves a private key and no keyring, which initKeyDb refuses (it cannot
// tell it from a store volume that is not mounted), and with a restart policy
// that is a crash loop until someone deletes the key by hand. The marker tells
// the two apart: it is only ever there for an unfinished first run, when nothing
// can have been encrypted with the key yet. (A keyring with no catalog yet is
// finished by openMetaDb, so the marker need not wait for the catalog.)
//
// It must not outlive the keyring: a marker left beside a real key turns the
// next empty or unmounted store volume into "an abandoned first run" and gets
// that key discarded (review round 4, A1). initKeyDb clears it as soon as
// lock.db exists, and openKeyDb clears any left by older versions.
const initMarkerFile = "cvc-init.pending"

// initMarkerStaleAfter is how old the marker must be before its first run is
// taken to have been abandoned. A first run takes seconds; the margin is so that
// a second instance starting beside a slow first one does not discard its key.
var initMarkerStaleAfter = 2 * time.Minute

// abandonedSuffix, plus a Unix timestamp, is appended to the key files of an
// abandoned first run when discardAbandonedFirstRun moves them aside.
const abandonedSuffix = ".abandoned."

func markInitStarted() error {
	if err := os.MkdirAll(KeyPath, 0700); err != nil {
		return err
	}
	return writeFileAtomic(path.Join(KeyPath, initMarkerFile), []byte(time.Now().UTC().Format(time.RFC3339)), 0600)
}

func clearInitMarker() {
	if err := os.Remove(path.Join(KeyPath, initMarkerFile)); err == nil {
		_ = syncDir(KeyPath) // best effort: a marker that comes back is a first run that is tried again
	}
}

// discardAbandonedFirstRun moves aside the key material of a first run that
// never finished, if the marker says so and is old enough. It reports whether it
// did. The files are renamed, not deleted: if the marker was wrong after all (a
// leftover beside a real key), the key every database depends on can still be
// put back.
func discardAbandonedFirstRun() (bool, error) {
	marker := path.Join(KeyPath, initMarkerFile)
	info, err := os.Stat(marker)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if time.Since(info.ModTime()) < initMarkerStaleAfter {
		return false, nil
	}
	stamp := abandonedSuffix + strconv.FormatInt(time.Now().Unix(), 10)
	log.Printf("A first start at %s did not finish (%s is %s old, and there is no keyring): moving the key it generated aside (to *%s) and starting over", KeyPath, initMarkerFile, time.Since(info.ModTime()).Round(time.Second), stamp)
	// What a first run leaves depends on the mode: the KMS-wrapped key, or the PEM
	// pair and its KDF parameters (review round 6, G-N7).
	files := []string{privateFile, publicFile, kdfFile}
	if KMSKeyConfig != nil {
		files = []string{kmsWrappedKeyFile}
	}
	for _, f := range files {
		p := path.Join(KeyPath, f)
		if err := os.Rename(p, p+stamp); err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	_ = syncDir(KeyPath) // best effort: what is moved aside is moved aside again
	return true, nil
}

// zeroUnlessShared clears b, the intermediate a key was derived from, unless it
// is the derived key itself or part of it (deriveKeyringKey hands legacyKey back
// unchanged when there is no operator secret, and zeroing it then would zero the
// live key). Same backing array is what counts, so the check is on the address of
// the first element of each (review round 6, G-N12).
func zeroUnlessShared(b, derived []byte) {
	if len(b) == 0 {
		return
	}
	if len(derived) > 0 && sameBacking(b, derived) {
		return
	}
	zeroBytes(b)
}

// sameBacking reports whether a and b are views of one array: they start in the
// same place, or one starts inside the other.
func sameBacking(a, b []byte) bool {
	aLo, bLo := uintptr(unsafe.Pointer(&a[0])), uintptr(unsafe.Pointer(&b[0]))
	aHi, bHi := aLo+uintptr(cap(a)), bLo+uintptr(cap(b))
	return aLo < bHi && bLo < aHi
}

// randomKey returns n bytes from the system CSPRNG, for use as an encryption key.
// randomValues, which builds names and the like from a 62-character alphabet,
// gives only ~5.95 bits a byte: 32 of them are ~190 bits of an AES-256 key.
func randomKey(n int) ([]byte, error) {
	key := make([]byte, n)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}
