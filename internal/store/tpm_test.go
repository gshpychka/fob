package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTPMPluginAndSystemdTransport(t *testing.T) {
	originalPlugin, originalCreds, originalPolicy := agePluginTPMPath, systemdCredsPath, tpmBrokerPolicy
	t.Cleanup(func() {
		agePluginTPMPath, systemdCredsPath, tpmBrokerPolicy = originalPlugin, originalCreds, originalPolicy
	})
	dir := t.TempDir()
	tpmBrokerPolicy = filepath.Join(dir, "policy")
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
--version) echo "age-plugin-tpm version 1.0.1+fob-hmac.2" ;;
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
	agePluginTPMPath = write("old-helper", `echo 'age-plugin-tpm version 1.0.1+fob-hmac.1'`)
	if _, err := keeper.newKey(t.Context()); err == nil {
		t.Fatal("a legacy TPM helper was accepted for key generation")
	}
	if _, err := keeper.identity(t.Context(), key); err == nil {
		t.Fatal("a legacy TPM helper was accepted for a provisioned key")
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
		if _, _, err := (tpmHelper{}).parseIdentity([]byte(input)); err == nil {
			t.Fatal("an identity with an invalid handle or recipient set was accepted")
		}
	}
}

func TestBrokerKeysRemainPinnedWhenPolicyChanges(t *testing.T) {
	restorePlugin, restoreBroker := agePluginTPMPath, tpmBrokerPath
	restorePolicy, restoreSystemd := tpmBrokerPolicy, systemdCredsPath
	t.Cleanup(func() {
		agePluginTPMPath, tpmBrokerPath = restorePlugin, restoreBroker
		tpmBrokerPolicy, systemdCredsPath = restorePolicy, restoreSystemd
	})
	dir := t.TempDir()
	tpmBrokerPolicy = filepath.Join(dir, "broker-policy")
	if err := os.WriteFile(tpmBrokerPolicy, nil, 0600); err != nil {
		t.Fatal(err)
	}

	write := func(name, script string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tpmBrokerPath = write("broker", `
case "$1" in
  --version) echo "fob-tpm+fob-broker.3";;
  --fob-generate)
    read -r pin <&3
    test "${#pin}" = 32
    printf '%s\n' '# Recipient: age1tag1qy' 'FOB-BROKER-KEY-1-c3ludGhldGlj';;
  *) exit 1;;
esac
`)
	agePluginTPMPath = write("direct", `test "$1" = --version && echo "direct+fob-hmac.2"`)
	systemdCredsPath = write("systemd", "cat")
	k := tpm{}
	v2, err := k.newKey(t.Context())
	if err != nil || !bytes.HasPrefix(v2, []byte(brokerKeyPrefix)) {
		t.Fatalf("broker enrollment: %v", err)
	}
	id, err := k.identity(t.Context(), v2)
	if err != nil || id.plugin != tpmBrokerPath || string(id.data) != "age1tag1qy\nFOB-BROKER-KEY-1-c3ludGhldGlj\n" {
		t.Fatalf("broker identity: %v", err)
	}
	tampered := bytes.Replace(v2, []byte(brokerKeyPrefix), []byte(tpmKeyPrefix), 1)
	if _, err := k.identity(t.Context(), tampered); err == nil {
		t.Fatal("direct transport accepted a broker ticket")
	}
	v1 := []byte(tpmKeyPrefix + strings.Repeat("X", 32) + "\n# Recipient: age1tag1qy\nAGE-PLUGIN-TPM-1QGQSRPY\n")
	id, err = k.identity(t.Context(), v1)
	if err != nil || id.plugin != agePluginTPMPath {
		t.Fatalf("direct identity under broker policy: %v", err)
	}
	if err := os.Remove(tpmBrokerPolicy); err != nil {
		t.Fatal(err)
	}
	id, err = k.identity(t.Context(), v2)
	if err != nil || id.plugin != tpmBrokerPath {
		t.Fatalf("lost broker pin: %v", err)
	}
	tpmBrokerPath = filepath.Join(dir, "missing")
	if _, err := k.identity(t.Context(), v2); err == nil {
		t.Fatal("opened broker key without its helper")
	}
	if err := os.WriteFile(tpmBrokerPolicy, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.newKey(t.Context()); err == nil {
		t.Fatal("silent software or direct fallback")
	}
}
