package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The packaged plugin adds descriptor-based authorization and a salted HMAC
// authorization session for the private-key operation.
var (
	tpmAgePath       = "age"
	agePluginTPMPath = "age-plugin-tpm"
	tpmBrokerPath    = "fob-tpm"
	// NixOS installs this marker alongside the socket policy. Socket failure
	// must not cause new keys to be generated using another transport.
	tpmBrokerPolicy = "/etc/fob/tpm-broker"
)

const (
	tpmKeyPrefix       = "FOB-TPM-1\n"
	brokerKeyPrefix    = "FOB-TPM-2\n"
	tpmFamilyPrefix    = "FOB-TPM-"
	brokerTicketPrefix = "FOB-BROKER-KEY-1-"
)

func brokerConfigured() (bool, error) {
	_, err := os.Lstat(tpmBrokerPolicy)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

type tpmHelper struct {
	broker bool
}

func (h tpmHelper) keyPrefix() string {
	if h.broker {
		return brokerKeyPrefix
	}
	return tpmKeyPrefix
}

// Preserve safe helper exit categories, without including any subprocess data.
func (h tpmHelper) failure(err error) error {
	if h.broker {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			// These statuses are part of the fob-tpm helper ABI.
			switch exit.ExitCode() {
			case 20:
				return errors.New("Fob TPM broker unavailable: check fob-tpm.socket")
			case 21:
				return errors.New("Fob TPM broker denied access: check the configured client account and its key")
			case 22:
				return errors.New("Fob TPM broker cannot access or use its TPM device")
			case 23:
				return errors.New("Fob TPM broker cannot use its private key state")
			case 24:
				return errors.New("Fob TPM broker could not unwrap this credential's file key")
			}
		}
		return fmt.Errorf("Fob TPM broker operation failed: %w", err)
	}
	device, openErr := os.OpenFile("/dev/tpmrm0", os.O_RDWR, 0)
	if openErr != nil {
		return fmt.Errorf("direct TPM access: %v; restricted hosts require the Fob TPM broker: %w", openErr, err)
	}
	device.Close()
	return err
}

type tpm struct{}

func (h tpmHelper) plugin(ctx context.Context) (string, error) {
	program, version := agePluginTPMPath, "+fob-hmac.2"
	if h.broker {
		program, version = tpmBrokerPath, "+fob-broker.3"
	}
	path, err := exec.LookPath(program)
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
	if !bytes.HasSuffix(bytes.TrimSpace(out), []byte(version)) {
		return "", fmt.Errorf("the TPM store requires %s with %s support", program, version)
	}
	return path, nil
}

func (tpm) newKey(ctx context.Context) ([]byte, error) {
	broker, err := brokerConfigured()
	if err != nil {
		return nil, err
	}
	helper := tpmHelper{broker: broker}
	path, err := helper.plugin(ctx)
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
		return nil, fmt.Errorf("generate TPM identity: %w", helper.failure(err))
	}
	defer clear(generated)
	if _, _, err := helper.parseIdentity(generated); err != nil {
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
	return append([]byte(helper.keyPrefix()), sealed...), nil
}

func (tpm) identity(ctx context.Context, key []byte) (ageIdentity, error) {
	helper := tpmHelper{broker: bytes.HasPrefix(key, []byte(brokerKeyPrefix))}
	sealed, ok := bytes.CutPrefix(key, []byte(helper.keyPrefix()))
	if !ok || len(bytes.TrimSpace(sealed)) == 0 {
		return ageIdentity{}, errors.New("invalid TPM store key")
	}
	path, err := helper.plugin(ctx)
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
	identity, recipient, err := helper.parseIdentity(generated)
	if err != nil {
		return ageIdentity{}, err
	}
	data := make([]byte, 0, len(recipient)+len(identity)+2)
	if helper.broker {
		// The client verifies recipient tags using the public key authenticated
		// in the same systemd credential as the ticket.
		data = append(data, recipient...)
		data = append(data, '\n')
	}
	data = append(data, identity...)
	return ageIdentity{
		data:      append(data, '\n'),
		plugin:    path,
		recipient: string(recipient),
		pin:       bytes.Clone(pin),
		tpm:       helper,
	}, nil
}

// Accept one TPM identity and its native tag recipient. age validates the
// recipient during encryption. The TPM helper parses the identity and checks
// its version and PIN status before performing a private-key operation.
func (h tpmHelper) parseIdentity(generated []byte) (identity, recipient []byte, err error) {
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
			prefix, alphabet := "AGE-PLUGIN-TPM-1", "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
			if h.broker {
				prefix, alphabet = brokerTicketPrefix, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			}
			payload, ok := bytes.CutPrefix(line, []byte(prefix))
			if identity != nil || !ok || len(payload) == 0 || !onlyChars(payload, alphabet) {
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
