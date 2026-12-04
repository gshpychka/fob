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
the TPM backend requires age 1.3 or later, `systemd-creds` 259 or later,
and the Fob build of age-plugin-tpm. The Nix package includes these tools.
For a Go installation, apply [Fob's plugin patch](nix/age-plugin-tpm-hmac.patch)
in an [age-plugin-tpm v1.0.1 checkout](https://github.com/Foxboron/age-plugin-tpm/tree/v1.0.1)
with `patch -p1 < /path/to/fob/nix/age-plugin-tpm-hmac.patch`, then run
`go install ./cmd/age-plugin-tpm` there and put the binary on your `PATH`.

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
| `tpm`, the Linux default with read/write access to `/dev/tpmrm0` | Credentials encrypted with age to a private key generated and used inside that TPM. |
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

The PIN and plaintext credential exist in process memory during use. Fob clears
its temporary authorization buffers when each operation finishes. The caller of
`credential_process` receives the plaintext AWS credentials.

### Project keys

A sealed store normally keeps its wrapped key in `$XDG_STATE_HOME/fob/key`.
To provision a project, put its wrapped key in your secrets manager, choose a
separate `XDG_STATE_HOME` and export the wrapped value as `FOB_STORE_KEY` in
the project's environment. Fob reads the key from that environment on every
invocation. For a TPM store it records a fingerprint of the encrypted package in
`store.json`. The project must supply the matching package on subsequent runs.
Use an independently generated key for each project. A same-user process with permission to inspect another process can
read the wrapped key from an environment that holds it.
