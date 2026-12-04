# fob

Sign-in to AWS IAM Identity Center, and credentials for the roles it grants.

One sign-in covers every account and role. Each role is an AWS profile named
`<account>/<role>`, and AWS SDKs fetch its credentials through
[`credential_process`](https://docs.aws.amazon.com/sdkref/latest/guide/feature-process-credentials.html).

## Install

With Nix, `packages.<system>.default` of the flake is the program, with the
tools it runs:

```nix
{
  inputs.fob = {
    url = "github:gshpychka/fob";
    inputs.nixpkgs.follows = "nixpkgs";
  };
}
```

With Go:

```console
$ go install github.com/gshpychka/fob@latest
```

A build by Go runs [fzf](https://github.com/junegunn/fzf) 0.61 or later and
[age](https://age-encryption.org) from the `PATH`, and on macOS
[age-plugin-se](https://github.com/remko/age-plugin-se) as well. On Linux,
the TPM backend requires age 1.4 or later, `systemd-creds` 259 or later,
and the Fob build of age-plugin-tpm. The Nix package includes these tools.
For a Go installation, apply the [TPM key exchange patch](nix/tpm-key-exchange.patch)
and then the [client patch](nix/age-plugin-tpm.patch) with `patch -p1` in an
[age-plugin-tpm v1.0.1 checkout](https://github.com/Foxboron/age-plugin-tpm/tree/v1.0.1).
For direct-device access, install `./cmd/age-plugin-tpm` with Go. For broker
access, copy `wire.go`, `peer_linux.go`, `client_linux.go` and `main_linux.go`
from Fob's `nix/broker/` into `cmd/fob-tpm/` in that checkout and install
`./cmd/fob-tpm`. Put the installed client on your `PATH`. The workstation
module installs the separate `tpm-key-broker` executable.

A line in `~/.zshrc` or `~/.bashrc` lets `fob` set the shell's AWS profile:

```sh
eval "$(fob init)"
```

Where `fob` joins the `PATH` after the shell has started, as in a direnv dev
shell, the startup file holds the output of `fob init` itself.

## Use

```console
$ fob
▸ IAM Identity Center start URL: https://example.awsapps.com/start
▸ IAM Identity Center region [eu-west-1]:
▸ Approve the sign-in: approval page
  Code: ABCD-EFGH
✓ Signed in until 18:42
✓ Synced 42 roles
✓ data-platform/Admin
```

`fob` signs you in when you are signed out, then opens a picker over your roles
and makes the profile you choose the shell's `AWS_PROFILE`.

The first sign-in asks for the instance and remembers it. The approval page is
a link the terminal opens on a click. A sign-in lasts the
[eight hours](https://docs.aws.amazon.com/sdkref/latest/guide/feature-sso-credentials.html)
of an IAM Identity Center access token.

The picker is fzf. It opens at once on the roles of the last sync. A sync in the
background adds the roles granted since, and runs to its end after you pick.

[`NO_COLOR`](https://no-color.org/) turns the colours off.

| Command | Does |
| --- | --- |
| `fob login [--force]` | Reuses a valid sign-in and syncs, signing in when needed. `--force` starts a new sign-in. |
| `fob sync` | Gives each role granted right now a profile in the AWS config file and prints the profile names. |
| `fob keygen tpm [--json]` | Generates and verifies a user-wrapped TPM key for a secrets manager. `--json` emits one JSON string. |
| `fob init` | Prints the shell function that exports the profile picked in `fob`. |
| `fob creds <account-id> <role-name>` | Prints a role's credentials for `credential_process`. The profiles call it, and it keeps the credentials in the store until 15 minutes before they expire. |

## Files

| File | Holds |
| --- | --- |
| `$FOB_CONFIG_FILE`, or `$XDG_CONFIG_HOME/fob/config.json` | The settings: `startUrl`, `region` and, to override the platform's default, `store`. |
| `$XDG_STATE_HOME/fob/` | The secrets, in the store, and the key of a sealed store. |
| `$AWS_CONFIG_FILE`, or `~/.aws/config` | The profiles. `fob` owns this file and asks before it replaces a config it did not write. |

## Stores

| `store` | Secrets at rest |
| --- | --- |
| `secure-enclave`, the macOS default | Sealed with [age](https://age-encryption.org) to a key in the Mac's Secure Enclave ([age-plugin-se](https://github.com/remko/age-plugin-se)). |
| `tpm`, the Linux default with the Fob TPM broker configured or direct access to `/dev/tpmrm0` | Credentials encrypted with age to a private key generated and used inside that TPM. |
| `systemd-creds`, the Linux default without access to a TPM | Credentials encrypted with age to a software key protected by [systemd user credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html). |
| `file` | Plain files that only their owner can read. Select this backend explicitly. |

On first use, Fob records the backend in `$XDG_STATE_HOME/fob/store.json`.
Later opens use that backend, including after a hardware or permissions change.
Existing stores use their original backend. To switch to TPM, choose a fresh
state directory, set `"store": "tpm"` in the settings and run `fob login`.

### TPM authorization

Fob generates a random 192-bit authorization secret for each TPM key.
It wraps that secret and the TPM key handle together with `systemd-creds --user`,
binding the package to the local machine and OS account. On each operation Fob
unwraps the package. For decryption it passes the authorization and handle to
the plugin over an anonymous pipe. The TPM authenticates the operation with a
salted HMAC session and returns the encrypted ECDH result to the plugin. Before
replacing a credential, Fob verifies the new ciphertext with the TPM.

TPM records use age's `p256tagv2` format. An observer needs the public
recipient to recognize that key from a record's encryption header. Existing TPM keys
and SOPS packages work with this format. If your store contains old
`p256tag` records, start with an empty store and sign in again using the
same key.

The PIN and plaintext credential exist in process memory during use. Fob clears
its temporary authorization buffers when each operation finishes. The caller of
`credential_process` receives the plaintext AWS credentials.

### NixOS workstations with a shared TPM

Import the module on the host and authorize the account that runs Fob.

```nix
{
  imports = [ inputs.fob.nixosModules.tpm ];
  services.fob-tpm = {
    enable = true;
    user = "alice";
  };
}
```

After activating the system configuration, run Fob as that account. The
systemd worker gets the TPM device permission. The account, Fob CLI, development
shell and AWS SDK keep their ordinary permissions. Both the host module and the
project's Fob package must support the broker.

The project client reads the age header, checks the v2 recipient tag, and
decrypts the credential payload. The host service creates TPM keys and opens
a single authenticated 16-byte key using HPKE (P-256, HKDF-SHA256 and
ChaCha20-Poly1305). At enrollment the client specifies the HPKE context,
which identifies the intended use of the key. The service binds the context,
the kernel-reported user ID, the TPM identity and the PIN into its ticket.
Each request must match that ticket before the service uses the TPM.

When upgrading from the previous broker, update the host service and project
client together. Existing SOPS packages remain usable with the same broker
state. Their tickets retain the HPKE context used by Fob when it wrote v2
records. Future changes to the project record format can ship in the client
while it uses the same service operations. A different HPKE context requires
enrolling a key for that purpose.

The worker keeps its ticket authentication key in
`/var/lib/fob-tpm/broker.key`. Preserve this private state across host
upgrades. Losing it requires a fresh enrollment and sign-in. A fresh Linux
store on a host configured for the broker fails closed when enrollment fails.

### Project keys

A sealed store normally keeps its wrapped key in `$XDG_STATE_HOME/fob/key`.
For a project, generate its wrapped key directly into the secrets manager.
On a host called `workstation`, the project shell can provision SOPS directly.

```sh
fob keygen tpm --json | sops set --value-stdin secrets.yaml '["fob_store_key"]["workstation"]'
```

Choose a separate `XDG_STATE_HOME` and export the wrapped value as `FOB_STORE_KEY` in
the project's environment. Fob reads the key from that environment on every
invocation. For a TPM store it records a fingerprint of the encrypted package in
`store.json`. The project must supply the matching package on subsequent runs.
Use an independently generated key for each project. A same-user process with permission to inspect another process can
read the wrapped key from an environment that holds it.
