package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSelectionPinsBackendBeforeTPMProvisioning(t *testing.T) {
	t.Setenv(keyVariable, "")
	dir := t.TempDir()
	failure := errors.New("TPM unavailable")
	_, err := openSelected(t.Context(), TPM, dir, func(kind Kind, first bool) (Store, error) {
		if kind != TPM || !first {
			t.Fatalf("initial selection = %s, first = %t", kind, first)
		}
		return nil, failure
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	_, err = openSelected(t.Context(), "", dir, func(kind Kind, _ bool) (Store, error) {
		if kind != TPM {
			t.Fatalf("retried with %s", kind)
		}
		return nil, failure
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	for _, weaker := range []Kind{File, SystemdCreds} {
		_, err := openSelected(t.Context(), weaker, dir, func(kind Kind, _ bool) (Store, error) {
			t.Fatalf("accepted backend switch to %s", kind)
			return nil, nil
		})
		if err == nil {
			t.Errorf("switch to %s succeeded", weaker)
		}
	}
	t.Setenv(keyVariable, tpmKeyPrefix+"environment-key")
	verify := func(kind Kind, first bool) (Store, error) {
		if kind != TPM || !first {
			t.Fatal("expected a validated TPM adoption")
		}
		return nil, failure
	}
	if _, err := openSelected(t.Context(), "", dir, verify); !errors.Is(err, failure) {
		t.Fatalf("unverified replacement: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, selectionFile))
	if err != nil || string(data) != "{\"backend\":\"tpm\"}\n" {
		t.Fatalf("failed adoption changed original marker: %s, %v", data, err)
	}
	stored := files{dir: filepath.Join(dir, "secrets")}
	if err := stored.Set(t.Context(), "session", []byte("ciphertext")); err != nil {
		t.Fatal(err)
	}
	if _, err := openSelected(t.Context(), "", dir, verify); err == nil || errors.Is(err, failure) {
		t.Fatalf("adopted a different environment key in a nonempty store: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "secrets", "session")); err != nil {
		t.Fatal(err)
	}
	if _, err := openSelected(t.Context(), "", dir, func(kind Kind, first bool) (Store, error) {
		if kind != TPM || !first {
			t.Fatal("missing enrollment verification")
		}
		return stored, nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keyVariable, "")
	if _, err := openSelected(t.Context(), "", dir, verify); err == nil || errors.Is(err, failure) {
		t.Fatalf("completed adoption failed to pin environment key: %v", err)
	}
}

func TestEnvironmentOnlySelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(keyVariable, tpmKeyPrefix+"test-wrapped-key")
	chooseTPM := func(kind Kind, first bool) (Store, error) {
		if kind != TPM || !first {
			t.Fatalf("env key selected %s, first = %t", kind, first)
		}
		return files{dir: filepath.Join(dir, "secrets")}, nil
	}
	rejected := errors.New("wrong user")
	_, err := openSelected(t.Context(), "", dir, func(Kind, bool) (Store, error) { return nil, rejected })
	if !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, selectionFile)); !os.IsNotExist(err) {
		t.Fatalf("failed key adoption left a marker: %v", err)
	}
	if _, err := openSelected(t.Context(), "", dir, chooseTPM); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != selectionFile {
		t.Fatalf("env key provisioning left unexpected files: %v, %v", entries, err)
	}
	metadata, err := os.ReadFile(filepath.Join(dir, selectionFile))
	if err != nil || bytes.Contains(metadata, []byte("test-wrapped-key")) {
		t.Fatalf("opaque environment key leaked into metadata or metadata unreadable: %v", err)
	}
	t.Setenv(keyVariable, tpmKeyPrefix+"test-wrapped-key\n")
	if _, err := openSelected(t.Context(), "", dir, func(Kind, bool) (Store, error) { return nil, nil }); err != nil {
		t.Fatalf("same key with trailing newline: %v", err)
	}
	t.Setenv(keyVariable, tpmKeyPrefix+"another-project-key")
	if _, err := openSelected(t.Context(), "", dir, func(Kind, bool) (Store, error) {
		t.Fatal("accepted a different project's key")
		return nil, nil
	}); err == nil {
		t.Fatal("expected mismatched key error")
	}
	t.Setenv(keyVariable, "")
	// A misplaced local key must never authorize a store created with an environment key.
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte("other-local-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = openSelected(t.Context(), "", dir, func(Kind, bool) (Store, error) {
		t.Fatal("accepted missing environment key")
		return nil, nil
	})
	if err == nil {
		t.Error("missing environment key was accepted")
	}
}

func TestUnmarkedStores(t *testing.T) {
	for _, tc := range []struct {
		name      string
		disk, env string
		secret    string
		requested Kind
		want      Kind
		wantEnv   bool
	}{
		{name: "legacy disk key", disk: "legacy wrapped key", want: legacyKind()},
		{name: "legacy environment", env: "legacy wrapped key", secret: "age-encryption.org/v1\n", want: legacyKind(), wantEnv: true},
		{name: "legacy key absent", secret: "age-encryption.org/v1\n"},
		{name: "legacy file", secret: "some secret", requested: File, want: File},
		{name: "sealed data explicitly as file", secret: "age-encryption.org/v1\n...", requested: File},
		{name: "legacy sealed key explicitly as file", disk: "legacy key", requested: File},
		{name: "provisioned broker key", disk: brokerKeyPrefix + "encrypted", want: TPM},
		{name: "broker environment key", env: brokerKeyPrefix + "encrypted", want: TPM, wantEnv: true},
		{name: "provisioned TPM key", disk: tpmKeyPrefix + "encrypted", want: TPM},
		{name: "TPM key as software", env: tpmKeyPrefix + "encrypted", requested: SystemdCreds},
		{name: "TPM override of legacy store", disk: "legacy", env: tpmKeyPrefix + "encrypted"},
		{name: "different TPM keys", disk: tpmKeyPrefix + "one", env: tpmKeyPrefix + "two"},
		{name: "same TPM key", disk: tpmKeyPrefix + "one\n", env: tpmKeyPrefix + "one", want: TPM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(keyVariable, tc.env)
			if tc.disk != "" {
				if err := os.WriteFile(filepath.Join(dir, "key"), []byte(tc.disk), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.secret != "" {
				f := files{dir: filepath.Join(dir, "secrets")}
				if err := f.Set(t.Context(), "session", []byte(tc.secret)); err != nil {
					t.Fatal(err)
				}
			}
			got, generating, err := firstSelection(tc.requested, dir)
			if tc.want == "" {
				if err == nil {
					t.Errorf("unexpected selection %+v", got)
				}
				return
			}
			if err != nil || got.Backend != tc.want || got.EnvironmentKey != tc.wantEnv || generating {
				t.Fatalf("selection: %+v, generate = %t, error = %v", got, generating, err)
			}
		})
	}
}

func TestConcurrentLocalKeyInitialization(t *testing.T) {
	t.Setenv(keyVariable, "")
	dir := t.TempDir()
	start := make(chan struct{})
	var group sync.WaitGroup
	firstOpens := 0 // protected by openSelected's store lock
	for range 8 {
		group.Go(func() {
			<-start
			_, err := openSelected(t.Context(), TPM, dir, func(kind Kind, first bool) (Store, error) {
				if kind != TPM {
					t.Errorf("selected %s", kind)
				}
				if first {
					firstOpens++
					return nil, os.WriteFile(filepath.Join(dir, "key"), []byte("same protected key"), 0o600)
				}
				data, err := os.ReadFile(filepath.Join(dir, "key"))
				if string(data) != "same protected key" {
					t.Errorf("second open read %q", data)
				}
				return nil, err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	group.Wait()
	if firstOpens != 1 {
		t.Errorf("initialized %d times", firstOpens)
	}
}
