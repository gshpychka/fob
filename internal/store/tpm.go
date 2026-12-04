package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// The packaged plugin adds descriptor-based authorization and a salted HMAC
// authorization session for the private-key operation.
var agePluginTPMPath = "age-plugin-tpm"

const tpmKeyPrefix = "FOB-TPM-1\n"

type tpm struct{}

func tpmPlugin(ctx context.Context) (string, error) {
	path, err := exec.LookPath(agePluginTPMPath)
	if err != nil {
		return "", err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, path, "--version")
	out, err := runPrivate(cmd, nil)
	if err != nil {
		return "", err
	}
	if !bytes.HasSuffix(bytes.TrimSpace(out), []byte("+fob-hmac.1")) {
		return "", errors.New("the TPM store requires Fob's age-plugin-tpm with file-descriptor PIN support")
	}
	return path, nil
}

func (tpm) newKey(ctx context.Context) ([]byte, error) {
	path, err := tpmPlugin(ctx)
	if err != nil {
		return nil, err
	}

	// The TPM's SHA-256 authValue holds 32 bytes. Encode 192 random bits as
	// 32 printable bytes to preserve the full PIN through the helper protocol.
	var random [24]byte
	defer clear(random[:])
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	var frame [33]byte
	defer clear(frame[:])
	base64.RawURLEncoding.Encode(frame[:32], random[:])
	frame[32] = '\n'

	cmd := exec.CommandContext(ctx, path, "--fob-generate")
	generated, err := runWithIdentity(cmd, frame[:], nil, false)
	if err != nil {
		return nil, fmt.Errorf("generate TPM identity: %w", err)
	}
	defer clear(generated)
	if _, _, err := parseTPMIdentity(generated); err != nil {
		return nil, err
	}

	// systemd authenticates and user-binds both the PIN and the identity,
	// including its public recipient. Only its encrypted output is persisted.
	pkg := make([]byte, 0, len(frame)+len(generated))
	pkg = append(pkg, frame[:]...)
	pkg = append(pkg, generated...)
	defer clear(pkg)
	sealed, err := (systemdCreds{}).creds(ctx, "encrypt", pkg)
	if err != nil {
		return nil, fmt.Errorf("wrap TPM authorization for this user: %w", err)
	}
	return append([]byte(tpmKeyPrefix), sealed...), nil
}

func (tpm) identity(ctx context.Context, key []byte) (ageIdentity, error) {
	sealed, ok := bytes.CutPrefix(key, []byte(tpmKeyPrefix))
	if !ok || len(bytes.TrimSpace(sealed)) == 0 {
		return ageIdentity{}, errors.New("invalid TPM store key")
	}
	path, err := tpmPlugin(ctx)
	if err != nil {
		return ageIdentity{}, err
	}
	pkg, err := (systemdCreds{}).creds(ctx, "decrypt", sealed, "--refuse-null")
	if err != nil {
		return ageIdentity{}, fmt.Errorf("unwrap TPM authorization for this user: %w", err)
	}
	defer clear(pkg)
	pin, generated, ok := bytes.Cut(pkg, []byte{'\n'})
	if !ok || len(pin) != 32 || !onlyChars(pin, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
		return ageIdentity{}, errors.New("invalid TPM store authorization")
	}
	identity, recipient, err := parseTPMIdentity(generated)
	if err != nil {
		return ageIdentity{}, err
	}
	return ageIdentity{
		data:      append(bytes.Clone(identity), '\n'),
		plugin:    path,
		recipient: string(recipient),
		pin:       bytes.Clone(pin),
	}, nil
}

// Accept one TPM identity and its native tag recipient. age validates the
// recipient during encryption. The TPM helper parses the identity and checks
// its version and PIN status before performing a private-key operation.
func parseTPMIdentity(generated []byte) (identity, recipient []byte, err error) {
	const bech32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	invalid := errors.New("invalid TPM identity or recipient")
	for line := range bytes.SplitSeq(generated, []byte{'\n'}) {
		switch {
		case bytes.HasPrefix(line, []byte("# Recipient: ")):
			value := line[len("# Recipient: "):]
			payload, ok := bytes.CutPrefix(value, []byte("age1tag1"))
			if recipient != nil || !ok || len(payload) == 0 || !onlyChars(payload, bech32) {
				return nil, nil, invalid
			}
			recipient = value
		case len(line) == 0 || line[0] == '#':
			continue
		default:
			payload, ok := bytes.CutPrefix(line, []byte("AGE-PLUGIN-TPM-1"))
			if identity != nil || !ok || len(payload) == 0 || !onlyChars(payload, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L") {
				return nil, nil, invalid
			}
			identity = line
		}
	}
	if identity == nil || recipient == nil {
		return nil, nil, invalid
	}
	return identity, recipient, nil
}

func onlyChars(value []byte, alphabet string) bool {
	for _, c := range value {
		if !strings.ContainsRune(alphabet, rune(c)) {
			return false
		}
	}
	return true
}
