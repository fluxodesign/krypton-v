package kryptonkv

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"

	"github.com/dgraph-io/badger/v4"
)

// ValidateConfiguration performs comprehensive validation of system configuration and environment
func ValidateConfiguration(ctx context.Context, config *Config, strict bool) error {
	var errors []error

	log.Println("[1/6] Validating store path...")
	if err := validateStorePath(config.StorePath); err != nil {
		errors = append(errors, err)
		if strict {
			return &ValidationError{Field: "Configuration", Code: 5001, Message: "store path validation failed"}
		}
		log.Printf("Warning: %v\n", err)
	}

	log.Println("[2/6] Validating key storage...")
	if err := validateKeyPath(KeyPath); err != nil {
		errors = append(errors, err)
		if strict {
			return &ValidationError{Field: "Configuration", Code: 5002, Message: "key path validation failed"}
		}
		log.Printf("Warning: %v\n", err)
	}

	log.Println("[3/6] Validating permissions...")
	if err := validatePermissions(config.StorePath); err != nil {
		errors = append(errors, err)
		if strict {
			return &ValidationError{Field: "Configuration", Code: 5003, Message: "permission validation failed"}
		}
		log.Printf("Warning: %v\n", err)
	}

	if err := validatePermissions(KeyPath); err != nil {
		errors = append(errors, err)
		if strict {
			return &ValidationError{Field: "Configuration", Code: 5004, Message: "key permission validation failed"}
		}
		log.Printf("Warning: %v\n", err)
	}

	log.Println("[4/6] Validating dependencies...")
	if err := validateDependencies(); err != nil {
		errors = append(errors, err)
		return &ValidationError{Field: "Configuration", Code: 5005, Message: "dependency validation failed"}
	}

	log.Println("[5/6] Validating encryption capability...")
	if err := validateEncryptionCapability(); err != nil {
		errors = append(errors, err)
		return &ValidationError{Field: "Configuration", Code: 5006, Message: "encryption validation failed"}
	}

	log.Println("[6/6] Validating GC configuration...")
	if err := validateGCConfig(); err != nil {
		errors = append(errors, err)
		if strict {
			return &ValidationError{Field: "Configuration", Code: 5007, Message: "GC config validation failed"}
		}
		log.Printf("Warning: %v\n", err)
	}

	// Additional configuration-specific validations
	if config.StorePath == "" {
		errors = append(errors, &ValidationError{Field: "StorePath", Code: 5010, Message: "store path is empty"})
	}

	if len(config.MetaFile) == 0 && loadMetaIdent().file != "" {
		log.Printf("Warning: MetaFile in config differs from runtime value\n")
	}

	// Check disk space (minimum 1GB free recommended)
	info, err := os.Stat(config.StorePath)
	if err != nil {
		errors = append(errors, &ValidationError{Field: "DiskSpace", Code: 5020, Message: "cannot stat store path"})
	} else {
		// Note: This is a basic check; more sophisticated disk space checking would require platform-specific code
		if !info.IsDir() {
			errors = append(errors, &ValidationError{Field: "StorePath", Code: 5021, Message: "store path is not a directory"})
		}
	}

	// Verify metaStorage and keyStorage are properly initialized
	if metaID := loadMetaIdent(); metaID.path == "" || metaID.file == "" {
		errors = append(errors, &ValidationError{Field: "MetaStorage", Code: 5030, Message: "meta storage not initialized"})
	}

	if keyStorage.path == "" || keyStorage.file == "" || len(keyStorage.key) != keyLength {
		errors = append(errors, &ValidationError{Field: "KeyStorage", Code: 5031, Message: "key storage not properly initialized"})
	}

	// Check if connection pool is accessible
	pool := GetConnectionPool()
	if pool == nil {
		errors = append(errors, &ValidationError{Field: "ConnectionPool", Code: 5040, Message: "connection pool not available"})
	} else {
		log.Println("Connection pool initialized successfully")
	}

	// Log validation results
	if len(errors) > 0 {
		log.Printf("Validation completed with %d warning(s)\n", len(errors))
		return &ValidationError{Field: "Configuration", Code: 5999, Message: "validation warnings detected"}
	}

	log.Println("All validations passed successfully")
	return nil
}

// validateStorePath validates that the store path exists and is accessible
func validateStorePath(storePath string) error {
	info, err := os.Stat(storePath)
	if os.IsNotExist(err) {
		return &ValidationError{Field: "StorePath", Code: 4096, Message: "store path does not exist"}
	}
	if err != nil {
		// Not "does not exist": permission denied, a loop of links. info is nil, and
		// the next line dereferenced it.
		return &ValidationError{Field: "StorePath", Code: 4096, Message: "store path cannot be inspected: " + err.Error()}
	}
	if !info.IsDir() {
		return &ValidationError{Field: "StorePath", Code: 4097, Message: "store path is not a directory"}
	}

	return nil
}

// validateKeyPath ensures key storage location is valid and secure
func validateKeyPath(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		parentDir := filepath.Dir(path)
		if _, err := os.Stat(parentDir); os.IsNotExist(err) {
			return &ValidationError{Field: "KeyPath", Code: 4103, Message: "key storage parent directory does not exist"}
		}
	}

	info, _ := os.Stat(path)
	if info != nil && !info.IsDir() {
		return &ValidationError{Field: "KeyPath", Code: 4104, Message: "key path is not a directory"}
	}

	return nil
}

// validatePermissions ensures directories have correct permissions
func validatePermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	// FileMode.Perm().String() renders as "-rwxrwxrwx", so comparing it with
	// "777" can never match; test the permission bits themselves.
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		log.Printf("Warning: path %s is world-writable (%#o)\n", path, uint32(perm))
	}
	// Group/other access to a directory holding databases or key material
	// lets another local account read what is meant to be this process's alone.
	if info.IsDir() && perm&0o077 != 0 {
		log.Printf("Warning: directory %s is accessible to group/other (%#o); 0700 is recommended\n", path, uint32(perm))
	}

	return nil
}

// validateDependencies ensures required system dependencies are available
func validateDependencies() error {
	// A directory made by os.MkdirTemp, not a name worked out from the clock: the
	// old one, in a shared /tmp, could be pre-created by another local user (or
	// made a symlink) to have this process write into a place of their choosing.
	testPath, err := os.MkdirTemp("", "kv_test_")
	if err != nil {
		return &ValidationError{Field: "Dependencies", Code: 4201, Message: "cannot create a scratch directory"}
	}
	defer func(path string) {
		err := os.RemoveAll(path)
		if err != nil {

		}
	}(testPath)

	opt := badger.DefaultOptions(testPath)
	db, err := badger.Open(opt)
	if err != nil {
		return &ValidationError{Field: "Dependencies", Code: 4200, Message: "Badger DB initialization failed"}
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil && err == nil {
			err = &ValidationError{Field: "Dependencies", Code: 4202, Message: "Badger DB close failed", Wrapped: closeErr}
		}
	}()

	return nil
}

// allowInsecureKeyPermsEnvVar lets a start go ahead with a key file other
// accounts can read, for filesystems that cannot represent 0600 (a bind mount
// from a desktop OS, a network share). It is an explicit choice, not a default.
const allowInsecureKeyPermsEnvVar = "KV_ALLOW_INSECURE_KEY_PERMS"

// checkKeyFilePermissions refuses to start with key material that group or other
// can read. validatePermissions looks at directories and only ever warned, so a
// private key left 0644 (a restore with the wrong umask, a copy from a shared
// folder) went unremarked, though it is the secret the keyring key is derived
// from. Files are checked, not just the directory around them, and the check is
// an error.
func checkKeyFilePermissions(dir string) error {
	if runtime.GOOS == "windows" || os.Getenv(allowInsecureKeyPermsEnvVar) != "" {
		return nil
	}
	for _, name := range []string{privateFile, kmsWrappedKeyFile, kdfFile} {
		p := filepath.Join(dir, name)
		info, err := os.Stat(p)
		if err != nil {
			continue // not present: not every setup has every file
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("%s is accessible to group or other (%#o); run `chmod 600 %s` (or set %s=1 if this filesystem cannot hold 0600)", p, uint32(perm), p, allowInsecureKeyPermsEnvVar)
		}
	}
	return nil
}

// validateEncryptionCapability ensures encryption functions work correctly
func validateEncryptionCapability() error {
	// The check is a sign and verify round trip through KeyPath/cvc-key.pem. In KMS mode
	// that file is never generated — the keyring key comes from KMS instead —
	// so insisting on it reported a failure on every start and, being an early
	// return, skipped the remaining checks.
	if KMSKeyConfig != nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(KeyPath, privateFile)); os.IsNotExist(err) {
		return &ValidationError{Field: "Encryption", Code: 4300, Message: "private key file not found"}
	}

	verified, err := signWithKeyPair([]byte("test_encryption"))
	if err != nil {
		return &ValidationError{Field: "Encryption", Code: 4301, Message: "signing with the key pair failed"}
	}
	if !verified {
		return &ValidationError{Field: "Encryption", Code: 4302, Message: "the public key does not match the private key"}
	}

	return nil
}

// validateGCConfig checks if Go runtime GC settings are appropriate
func validateGCConfig() error {
	// SetGCPercent is the only way to read the current value, and it also sets
	// one; restore it straight away so this check never leaves the GC off.
	gcPercent := debug.SetGCPercent(-1)
	debug.SetGCPercent(gcPercent)
	if gcPercent < 20 || gcPercent > 100 {
		log.Printf("Warning: GC percent is %d, recommended range is 20-100\n", gcPercent)
	}
	return nil
}
