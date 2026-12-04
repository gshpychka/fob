package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Locations of the age tools; a build pins them with -X.
var (
	agePath         = "age"
	ageKeygenPath   = "age-keygen"
	agePluginSEPath = "age-plugin-se"
)

// keeper binds the key of a sealed store to this machine.
type keeper interface {
	newKey(ctx context.Context) ([]byte, error)
	identity(ctx context.Context, key []byte) (ageIdentity, error)
}

// keyVariable names the environment variable that can hold the key of a sealed store.
const keyVariable = "FOB_STORE_KEY"

// storeKey is called under the store's initialization lock.
func storeKey(ctx context.Context, keeper keeper, dir string) ([]byte, error) {
	if key := os.Getenv(keyVariable); key != "" {
		return []byte(key), nil
	}
	kept := files{dir: dir}
	key, err := kept.Get(ctx, "key")
	if !errors.Is(err, ErrNotFound) {
		return key, err
	}
	if key, err = keeper.newKey(ctx); err != nil {
		return nil, err
	}
	return key, kept.Set(ctx, "key", key)
}

// sealed holds only the at-rest key between operations.
type sealed struct {
	files  files
	key    []byte
	keeper keeper
}

type ageIdentity struct {
	data      []byte
	plugin    string
	recipient string // TPM public recipient
	pin       []byte // TPM authorization
	tpm       tpmHelper
}

func (id ageIdentity) clear() {
	clear(id.pin)
	clear(id.data)
}

func (s sealed) Get(ctx context.Context, name string) ([]byte, error) {
	ciphertext, err := s.files.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	id, err := s.keeper.identity(ctx, s.key)
	if err != nil {
		return nil, err
	}
	defer id.clear()
	return id.decrypt(ctx, ciphertext, false)
}

func (s sealed) Set(ctx context.Context, name string, secret []byte) error {
	id, err := s.keeper.identity(ctx, s.key)
	if err != nil {
		return err
	}
	defer id.clear()
	ciphertext, err := id.encrypt(ctx, secret)
	if err != nil {
		return err
	}
	return s.files.Set(ctx, name, ciphertext)
}

func (id ageIdentity) encrypt(ctx context.Context, secret []byte) ([]byte, error) {
	if id.recipient == "" {
		return id.age(ctx, "--encrypt", secret)
	}
	cmd := exec.CommandContext(ctx, tpmAgePath, "--encrypt", "--recipient", id.recipient)
	ciphertext, err := runPrivate(cmd, secret)
	if err != nil {
		return nil, err
	}
	// Encryption uses only the public recipient. Verify that this device and PIN
	// can actually recover the file before replacing a working credential.
	if _, err := id.decrypt(ctx, ciphertext, true); err != nil {
		return nil, fmt.Errorf("verify TPM encryption: %w", err)
	}
	return ciphertext, nil
}

func (id ageIdentity) decrypt(ctx context.Context, ciphertext []byte, discard bool) ([]byte, error) {
	if id.recipient == "" {
		return id.age(ctx, "--decrypt", ciphertext)
	}
	key := make([]byte, 0, len(id.pin)+1+len(id.data))
	key = append(key, id.pin...)
	key = append(key, '\n')
	key = append(key, id.data...)
	defer clear(key)
	out, err := runWithIdentity(exec.CommandContext(ctx, id.plugin, "--fob-decrypt"), key, ciphertext, discard)
	if err != nil {
		return nil, id.tpm.failure(err)
	}
	return out, nil
}

// age handles the original identity formats through age's identity file interface.
func (id ageIdentity) age(ctx context.Context, mode string, input []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, agePath, mode, "--identity", "/dev/fd/3")
	cmd.Env = helperEnv()
	if filepath.IsAbs(id.plugin) {
		cmd.Env = append(cmd.Env, "PATH="+filepath.Dir(id.plugin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	return runWithIdentity(cmd, id.data, input, false)
}

// runWithIdentity passes key on its own anonymous pipe, separate from stdin.
func runWithIdentity(cmd *exec.Cmd, key, input []byte, discard bool) ([]byte, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.ExtraFiles = []*os.File{reader}
	done := make(chan error, 1)
	go func() {
		_, err := writer.Write(key)
		writer.Close()
		done <- err
	}()
	var output []byte
	if discard {
		// A nil stdout sends plaintext directly to /dev/null in the helper.
		err = runPrivateTo(cmd, input, nil)
	} else {
		output, err = runPrivate(cmd, input)
	}
	reader.Close() // wake the writer even if the command failed to start
	writeErr := <-done
	if err != nil {
		return nil, err
	}
	if writeErr != nil {
		clear(output)
		return nil, fmt.Errorf("send identity to %s: %w", filepath.Base(cmd.Path), writeErr)
	}
	return output, nil
}

// helperEnv keeps store keys out of subprocess environments and selects the
// physical TPM even if the caller has configured the plugin's test simulator.
func helperEnv() []string {
	var env []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case keyVariable, "AGE_TPM_PIN", "_AGE_TPM_SIMULATOR", "AGEDEBUG":
			continue
		}
		env = append(env, entry)
	}
	return env
}

// Helpers that touch private material may emit partial plaintext on failure or
// include their inputs in diagnostics. Only return successful stdout.
func runPrivate(cmd *exec.Cmd, input []byte) ([]byte, error) {
	var stdout bytes.Buffer
	if err := runPrivateTo(cmd, input, &stdout); err != nil {
		clear(stdout.Bytes())
		return nil, err
	}
	return stdout.Bytes(), nil
}

func runPrivateTo(cmd *exec.Cmd, input []byte, output io.Writer) error {
	if cmd.Env == nil {
		cmd.Env = helperEnv()
	}
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = output
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(cmd.Path), err)
	}
	return nil
}
