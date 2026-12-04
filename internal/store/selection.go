package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/gshpychka/fob/internal/atomicfile"
)

const selectionFile = "store.json"

// The state directory, including the backend and key source, belongs to one store.
type selection struct {
	Backend        Kind   `json:"backend"`
	EnvironmentKey bool   `json:"environmentKey,omitempty"`
	KeyDigest      string `json:"keyDigest,omitempty"`
}

func validKind(kind Kind) bool {
	return kind == File || kind == SecureEnclave || kind == SystemdCreds || kind == TPM
}

// Hold a lock across choosing the backend and creating its key. Concurrent first
// opens (including SDK processes) must all see the same backend and key.
func openSelected(ctx context.Context, requested Kind, dir string, open func(Kind, bool) (Store, error)) (Store, error) {
	if requested != "" && !validKind(requested) {
		return nil, fmt.Errorf("unknown store %q", requested)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer lock.Close() // closing the descriptor also releases the flock
	if err := lockStore(ctx, lock); err != nil {
		return nil, err
	}

	path := filepath.Join(dir, selectionFile)
	data, err := os.ReadFile(path)
	if err == nil {
		var current selection
		if err := json.Unmarshal(data, &current); err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		checkErr := current.check(requested, dir)
		if checkErr == nil {
			return open(current.Backend, false)
		}
		// A failed first enrollment can leave just the TPM selection. Adopt
		// a provisioned key only if the local key and secrets are both absent.
		envKey := os.Getenv(keyVariable)
		if current.Backend != TPM || current.EnvironmentKey || !errors.Is(checkErr, fs.ErrNotExist) ||
			!(strings.HasPrefix(envKey, brokerKeyPrefix) || strings.HasPrefix(envKey, tpmKeyPrefix)) {
			return nil, checkErr
		}
		if _, err := os.Lstat(filepath.Join(dir, "key")); !errors.Is(err, fs.ErrNotExist) {
			return nil, checkErr
		}
		if populated, err := hasSecrets(dir, false); err != nil {
			return nil, err
		} else if populated {
			return nil, checkErr
		}
		requested = TPM
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	chosen, generatingKey, err := firstSelection(requested, dir)
	if err != nil {
		return nil, err
	}
	// Record the backend before a local key can exist. After a crash or a failed
	// TPM operation the next open must retry the same backend.
	save := func() error {
		data, err := json.Marshal(chosen)
		if err != nil {
			return err
		}
		return atomicfile.Write(path, append(data, '\n'))
	}
	if generatingKey {
		if err := save(); err != nil {
			return nil, err
		}
		return open(chosen.Backend, true)
	}
	// Validate an existing or externally supplied key before adopting the store.
	s, err := open(chosen.Backend, true)
	if err != nil {
		return nil, err
	}
	if err := save(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s selection) check(requested Kind, dir string) error {
	pinsKey := s.Backend == TPM && s.EnvironmentKey
	if !validKind(s.Backend) || s.Backend == File && s.EnvironmentKey || pinsKey != (s.KeyDigest != "") {
		return fmt.Errorf("invalid store selection in %s", dir)
	}
	if requested != "" && requested != s.Backend {
		return fmt.Errorf("store in %s uses %s, configuration requests %s", dir, s.Backend, requested)
	}
	envKey := os.Getenv(keyVariable)
	if s.EnvironmentKey && envKey == "" {
		return fmt.Errorf("store in %s requires %s", dir, keyVariable)
	}
	if pinsKey && keyDigest(envKey) != s.KeyDigest {
		return fmt.Errorf("%s differs from the TPM store key for %s", keyVariable, dir)
	}
	if s.Backend == TPM && !s.EnvironmentKey && envKey != "" {
		return checkLocalTPMKey(dir, envKey)
	}
	if s.Backend == File || envKey != "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, "key")); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// An interrupted provisioning may have recorded its backend before making a key.
	populated, err := hasSecrets(dir, false)
	if err != nil {
		return err
	}
	if populated {
		return fmt.Errorf("key for existing %s store in %s is missing", s.Backend, dir)
	}
	return nil
}

func lockStore(ctx context.Context, dir *os.File) error {
	for {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func firstSelection(requested Kind, dir string) (selection, bool, error) {
	var none selection
	diskTPM, err := hasPrefix(filepath.Join(dir, "key"), tpmFamilyPrefix)
	diskKey := !errors.Is(err, fs.ErrNotExist)
	if diskKey && err != nil {
		return none, false, err
	}
	populated, err := hasSecrets(dir, requested == File)
	if err != nil {
		return none, false, err
	}
	envKey := os.Getenv(keyVariable)
	envTPM := strings.HasPrefix(envKey, tpmFamilyPrefix)
	if diskKey && envKey != "" && diskTPM != envTPM {
		return none, false, fmt.Errorf("local key and %s select different backends: use separate state directories", keyVariable)
	}
	kind := requested
	switch {
	case diskTPM || envTPM:
		if kind != "" && kind != TPM {
			return none, false, fmt.Errorf("TPM store key requires the %s backend", TPM)
		}
		kind = TPM
	case kind == "" && (diskKey || envKey != "" || populated):
		// Before stores recorded their backend, hardware availability was
		// irrelevant to which backend had written the key.
		kind = legacyKind()
	case kind == "":
		kind, err = defaultStoreKind()
		if err != nil {
			return none, false, err
		}
	}
	if kind == File && diskKey {
		return none, false, fmt.Errorf("existing sealed store in %s has a key", dir)
	}
	if kind != File && populated && !diskKey && envKey == "" {
		return none, false, fmt.Errorf("existing store in %s requires its key or %s", dir, keyVariable)
	}
	chosen := selection{Backend: kind, EnvironmentKey: kind != File && !diskKey && envKey != ""}
	if chosen.Backend == TPM && chosen.EnvironmentKey {
		chosen.KeyDigest = keyDigest(envKey)
	}
	if chosen.Backend == TPM && diskKey && envKey != "" {
		if err := checkLocalTPMKey(dir, envKey); err != nil {
			return none, false, err
		}
	}
	return chosen, kind != File && !diskKey && envKey == "", nil
}

func checkLocalTPMKey(dir, envKey string) error {
	key, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		return fmt.Errorf("reading local TPM key: %w", err)
	}
	if keyDigest(string(key)) != keyDigest(envKey) {
		return fmt.Errorf("%s differs from the local TPM key for %s", keyVariable, dir)
	}
	return nil
}

func keyDigest(key string) string {
	// Shell command substitution strips trailing newlines from the opaque package.
	sum := sha256.Sum256([]byte(strings.TrimRight(key, " \t\r\n")))
	return hex.EncodeToString(sum[:])
}

func hasPrefix(path, prefix string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, len(prefix))
	_, err = io.ReadFull(f, buf)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false, nil
	}
	return string(buf) == prefix, err
}

func hasSecrets(dir string, checkPlaintext bool) (bool, error) {
	dir = filepath.Join(dir, "secrets")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if checkPlaintext {
		for _, entry := range entries {
			sealed, err := hasPrefix(filepath.Join(dir, entry.Name()), "age-encryption.org/v1\n")
			if err != nil {
				return false, err
			}
			if sealed {
				return false, fmt.Errorf("existing encrypted secrets in %s require a sealed backend", dir)
			}
		}
	}
	return len(entries) > 0, nil
}

func legacyKind() Kind {
	if runtime.GOOS == "darwin" {
		return SecureEnclave
	}
	return SystemdCreds
}

func defaultStoreKind() (Kind, error) {
	if runtime.GOOS != "linux" {
		return legacyKind(), nil
	}
	if broker, err := brokerConfigured(); broker || err != nil {
		return TPM, err
	}
	// age-plugin-tpm opens the Linux TPM 2.0 resource manager for both
	// reading and writing. An error after selecting it propagates to the caller.
	device, err := os.OpenFile("/dev/tpmrm0", os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return SystemdCreds, nil
	}
	if err != nil {
		return "", fmt.Errorf("opening TPM: %w", err)
	}
	return TPM, device.Close()
}
