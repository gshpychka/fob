// Package store keeps named secrets at rest.
package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrNotFound reports a name without a secret stored under it.
var ErrNotFound = errors.New("secret not found")

// Store holds secrets by name.
type Store interface {
	// Get returns the secret stored under name, or ErrNotFound.
	Get(ctx context.Context, name string) ([]byte, error)
	Set(ctx context.Context, name string, secret []byte) error
}

// Kind names a storage backend.
type Kind string

const (
	// File keeps each secret in a file only its owner can read.
	File Kind = "file"
	// SecureEnclave seals each file with age to a key in the Mac's Secure Enclave.
	SecureEnclave Kind = "secure-enclave"
	// TPM encrypts to a TPM-generated key with a user-bound authorization secret.
	TPM Kind = "tpm"
	// SystemdCreds seals each file with age to a key that systemd seals for the machine and the user.
	SystemdCreds Kind = "systemd-creds"
)

// Open reopens the store in dir, selecting its backend on first use.
// An empty kind requests the default for a new store.
func Open(ctx context.Context, kind Kind, dir string) (Store, error) {
	return openSelected(ctx, kind, dir, func(selected Kind, first bool) (Store, error) {
		secrets := files{dir: filepath.Join(dir, "secrets")}
		var k keeper
		switch selected {
		case File:
			return secrets, nil
		case TPM:
			k = tpm{}
		case SecureEnclave:
			k = enclave{}
		case SystemdCreds:
			k = systemdCreds{}
		default:
			return nil, fmt.Errorf("unknown store %q", selected)
		}
		key, err := storeKey(ctx, k, dir)
		if err != nil {
			return nil, err
		}
		s := sealed{files: secrets, key: key, keeper: k}
		if first {
			// Validate imported keys before recording the backend and key source.
			id, err := k.identity(ctx, key)
			if err != nil {
				return nil, err
			}
			defer id.clear()
			if selected == TPM {
				if err := s.verifyEnrollment(ctx, id); err != nil {
					return nil, err
				}
			}
		}
		return s, nil
	})
}

// Before pinning a TPM key to an imported store, prove it opens the existing
// ciphertext. An otherwise valid key may belong to another project.
func (s sealed) verifyEnrollment(ctx context.Context, id ageIdentity) error {
	records, err := os.ReadDir(s.files.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(records) == 0 {
		_, err := id.encrypt(ctx, []byte("fob TPM enrollment"))
		return err
	}
	for _, record := range records {
		data, err := s.files.Get(ctx, record.Name())
		if err != nil {
			return err
		}
		if _, err := id.decrypt(ctx, data, true); err != nil {
			return fmt.Errorf("verify existing credential %q: %w", record.Name(), err)
		}
	}
	return nil
}
