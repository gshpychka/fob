package store

import (
	"context"
	"os/exec"
)

// systemdCreds keeps the key as a credential that systemd seals for this machine and user.
//
// https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html
type systemdCreds struct{}

var systemdCredsPath = "systemd-creds"

func (s systemdCreds) newKey(ctx context.Context) ([]byte, error) {
	identity, err := runPrivate(exec.CommandContext(ctx, ageKeygenPath), nil)
	if err != nil {
		return nil, err
	}
	defer clear(identity)
	return s.creds(ctx, "encrypt", identity)
}

func (s systemdCreds) identity(ctx context.Context, key []byte) (ageIdentity, error) {
	data, err := s.creds(ctx, "decrypt", key)
	return ageIdentity{data: data}, err
}

// creds runs systemd-creds over input; the credential carries the name of the variable that can hold it.
func (systemdCreds) creds(ctx context.Context, verb string, input []byte, options ...string) ([]byte, error) {
	args := []string{"--user", "--no-ask-password", "--name=" + keyVariable}
	args = append(args, options...)
	cmd := exec.CommandContext(ctx, systemdCredsPath, append(args, verb, "-", "-")...)
	return runPrivate(cmd, input)
}
