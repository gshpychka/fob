package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTPMPluginAndSystemdTransport(t *testing.T) {
	originalPlugin, originalCreds := agePluginTPMPath, systemdCredsPath
	t.Cleanup(func() { agePluginTPMPath, systemdCredsPath = originalPlugin, originalCreds })
	dir := t.TempDir()
	write := func(name, script string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("AGE_TPM_PIN", "inherited-pin")
	t.Setenv("_AGE_TPM_SIMULATOR", "1")
	t.Setenv("AGEDEBUG", "1")
	t.Setenv("FOB_STORE_KEY", "inherited-key")

	// Verify the caller provides the PIN only on descriptor 3 and requests
	// user- and name-bound wrapping in both directions.
	const clean = `test -z "${AGE_TPM_PIN-}${_AGE_TPM_SIMULATOR-}${AGEDEBUG-}${FOB_STORE_KEY-}"
`
	agePluginTPMPath = write("age-plugin-tpm", clean+`
test "$#" = 1
case "$1" in
--version) echo "age-plugin-tpm version 1.0.1+fob-hmac.1" ;;
--fob-generate)
	IFS= read -r pin <&3
	test "${#pin}" = 32
	if read -r extra <&3; then exit 1; fi
	if read -r extra; then exit 1; fi
	printf '%s\n' '# Recipient: age1tag1qppqp' '' 'AGE-PLUGIN-TPM-1QGQSRPY'
	;;
*) exit 1 ;;
esac
`)
	systemdCredsPath = write("systemd-creds", clean+`
case "$*" in
'--user --no-ask-password --name=FOB_STORE_KEY encrypt - -') echo TEST-FRAME; cat ;;
'--user --no-ask-password --name=FOB_STORE_KEY --refuse-null decrypt - -')
	IFS= read -r header
	test "$header" = TEST-FRAME
	cat
	;;
*) exit 1 ;;
esac
`)
	keeper := tpm{}
	makeIdentity := func() ([]byte, ageIdentity) {
		t.Helper()
		key, err := keeper.newKey(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		id, err := keeper.identity(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		return key, id
	}
	key, one := makeIdentity()
	_, two := makeIdentity()
	if one.plugin != agePluginTPMPath || one.recipient != "age1tag1qppqp" || string(one.data) != "AGE-PLUGIN-TPM-1QGQSRPY\n" {
		t.Fatal("the TPM identity or recipient changed during wrapping")
	}
	if len(one.pin) != 32 || bytes.Equal(one.pin, two.pin) || !onlyChars(one.pin, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
		t.Fatal("TPM authorization was malformed or reused across keys")
	}
	for _, invalid := range [][]byte{
		[]byte("legacy protected key"),
		[]byte(tpmKeyPrefix),
		[]byte(tpmKeyPrefix + "invalid ciphertext\n"),
		bytes.Replace(key, one.pin, []byte("short"), 1),
		bytes.Replace(key, one.pin, bytes.Repeat([]byte{' '}, 32), 1),
		append(bytes.Clone(key), []byte("AGE-PLUGIN-OTHER-1A\n")...),
	} {
		if _, err := keeper.identity(t.Context(), invalid); err == nil {
			t.Fatal("an invalid or unauthorized key was accepted")
		}
	}

	// A helper may emit plaintext before finding a damaged final age chunk.
	// The SDK caller must receive only the failure.
	one.plugin = write("failed-decrypt", clean+`
test "$#" = 1 && test "$1" = --fob-decrypt
IFS= read -r pin <&3
IFS= read -r id <&3
test "${#pin}" = 32
test "$id" = 'AGE-PLUGIN-TPM-1QGQSRPY'
if test "$(cat)" = intact; then printf '%s' 'valid-secret'; exit 0; fi
printf '%s' 'partial-secret'
printf '%s' 'partial-secret' >&2
exit 1
`)
	out, err := one.decrypt(t.Context(), []byte("intact"), false)
	if err != nil || string(out) != "valid-secret" {
		t.Fatal("TPM decrypt helper received invalid arguments, descriptors or environment")
	}
	out, err = one.decrypt(t.Context(), []byte("damaged"), false)
	if len(out) != 0 || err == nil || strings.Contains(err.Error(), "partial-secret") {
		t.Fatal("failed decryption exposed helper output")
	}

	// Reopening an externally provisioned key must enforce the same helper
	// capability check as generating a new one.
	agePluginTPMPath = write("unpatched", `echo 'age-plugin-tpm version 1.0.1'`)
	if _, err := keeper.newKey(t.Context()); err == nil {
		t.Fatal("an unpatched plugin was accepted for key generation")
	}
	if _, err := keeper.identity(t.Context(), key); err == nil {
		t.Fatal("an unpatched plugin was accepted for a provisioned key")
	}
}

func TestTPMIdentityRejectsUnexpectedKeyMaterial(t *testing.T) {
	const valid = "# Recipient: age1tag1q9ps8\n\nAGE-PLUGIN-TPM-1QGQS0P\n"
	for _, input := range []string{
		strings.Replace(valid, "age1tag1", "age1other1", 1),
		strings.Replace(valid, "age1tag1q9ps8", "age1tag1q9ps8 age1tag1p", 1),
		strings.Replace(valid, "QGQS", "P-I-N", 1),
		strings.Replace(valid, "TPM-1", "OTHER-1", 1),
		strings.Replace(valid, "AGE-PLUGIN-TPM-1QGQS0P", "", 1),
		strings.Replace(valid, "# Recipient: ", "# ", 1),
		valid + "# Recipient: age1tag1p\n",
		valid + "AGE-PLUGIN-TPM-1QGQS9\n",
		valid + "AGE-SECRET-KEY-1X\n",
	} {
		if _, _, err := parseTPMIdentity([]byte(input)); err == nil {
			t.Fatal("an identity with an invalid handle or recipient set was accepted")
		}
	}
}
