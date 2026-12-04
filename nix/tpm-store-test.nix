{ pkgs, fob }:
let
  # Seed a synthetic, unexpired role through the same Store.Set used after login.
  seed = fob.overrideAttrs {
    pname = "fob-test-fixture";
    subPackages = [ "cmd/seed" ];
    doCheck = false;
    postPatch = ''
      mkdir -p cmd/seed
      cat > cmd/seed/main.go <<'GO'
      package main
      import (
        "context"
        "log"
        "os"
        "github.com/gshpychka/fob/internal/store"
      )
      func main() {
        ctx := context.Background()
        s, err := store.Open(ctx, "", os.Args[1])
        if err != nil { log.Fatal(err) }
        if err := s.Set(ctx, "role.111111111111.Reader", []byte(`{"AccessKeyID":"fixture","Expiration":"2100-01-01T00:00:00Z"}`)); err != nil {
          log.Fatal(err)
        }
      }
      GO
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "fob-tpm-store";
  nodes.machine = {
    virtualisation.tpm.enable = true;
    security.tpm2.enable = true;
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "tss" ];
    };
    users.users.bob = {
      isNormalUser = true;
      extraGroups = [ "tss" ];
    };
    environment.systemPackages = [
      fob
      pkgs.age
    ];
  };

  testScript = ''
    import json
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_file("/dev/tpmrm0")
    machine.succeed("systemd-creds setup")
    state = "/home/alice/state"
    role = "fob creds 111111111111 Reader </dev/null"

    def as_user(user, command):
        return f"runuser -u {user} -- sh -ec {shlex.quote(command)}"

    def creds(user, state):
        return as_user(user, f"XDG_STATE_HOME={state} {role}")

    machine.succeed(as_user("alice", "${seed}/bin/seed " + state + "/fob"))
    assert json.loads(machine.succeed(f"cat {state}/fob/store.json"))["backend"] == "tpm"
    assert json.loads(machine.succeed(creds("alice", state)))["AccessKeyId"] == "fixture"

    # Reproduce the original, unmarked systemd-creds format on the TPM-equipped VM.
    legacy = "/home/alice/legacy"
    stored = shlex.quote(json.dumps({"AccessKeyID": "legacy-fixture", "Expiration": "2100-01-01T00:00:00Z"}))
    wrap = "systemd-creds --user --name=FOB_STORE_KEY"
    machine.succeed(as_user("alice", (
        f"umask 077; mkdir -p {legacy}/fob/secrets; cd {legacy}/fob; "
        f"age-keygen | {wrap} encrypt - - > key; "
        f"recipient=$({wrap} decrypt - - < key | age-keygen -y); "
        f'echo {stored} | age --encrypt -r "$recipient" > secrets/role.111111111111.Reader'
    )))
    assert json.loads(machine.succeed(creds("alice", legacy)))["AccessKeyId"] == "legacy-fixture"
    assert json.loads(machine.succeed(f"cat {legacy}/fob/store.json"))["backend"] == "systemd-creds"

    # Bob can use this TPM and read his copy of every file, including the wrapper.
    machine.succeed(f"cp -r {state} /home/bob/state && chown -R bob:users /home/bob/state")
    machine.succeed(as_user("bob", "test -r /home/bob/state/fob/key && test -w /dev/tpmrm0"))
    machine.fail(creds("bob", "/home/bob/state"))
    unwrap = "tail -n+2 {key} | systemd-creds --user --no-ask-password --name=FOB_STORE_KEY decrypt - - >/dev/null"
    machine.succeed(as_user("alice", unwrap.format(key=state + "/fob/key")))
    machine.fail(as_user("bob", unwrap.format(key="/home/bob/state/fob/key")))

    # Both local keys work for their own ciphertext on the same TPM and user.
    other = "/home/alice/other"
    machine.succeed(as_user("alice", "${seed}/bin/seed " + other + "/fob"))
    assert json.loads(machine.succeed(creds("alice", other)))["AccessKeyId"] == "fixture"

    # A valid key from another store cannot adopt these unmarked ciphertexts.
    project = "/home/alice/project"
    machine.succeed(as_user("alice", f"mkdir -p {project}/fob && cp -r {state}/fob/secrets {project}/fob/"))

    def project_creds(key_state):
        env = f'FOB_STORE_KEY="$(cat {key_state}/fob/key)" XDG_STATE_HOME={project}'
        return as_user("alice", f"{env} {role} > {project}/output")

    machine.fail(project_creds(other))
    machine.succeed(f"test ! -s {project}/output && test ! -e {project}/fob/store.json")

    # Retrying with the matching environment key adopts the ciphertext.
    machine.succeed(project_creds(state))
    assert json.loads(machine.succeed(f"cat {project}/output"))["AccessKeyId"] == "fixture"
    assert json.loads(machine.succeed(f"cat {project}/fob/store.json"))["backend"] == "tpm"
    machine.succeed(f"test ! -e {project}/fob/key")
    machine.fail(creds("alice", project))
    machine.fail(project_creds(other))
    machine.succeed(f"test ! -s {project}/output")

    # The persisted choice must fail when its TPM device disappears.
    machine.succeed("chmod 000 /dev/tpmrm0")
    machine.fail(as_user("alice", f"XDG_STATE_HOME={state} {role} > {state}/output"))
    machine.succeed(f"test ! -s {state}/output")
    assert json.loads(machine.succeed(f"cat {state}/fob/store.json"))["backend"] == "tpm"

    fresh = "/home/alice/without-tpm"
    machine.succeed(as_user("alice", "${seed}/bin/seed " + fresh + "/fob"))
    assert json.loads(machine.succeed(f"cat {fresh}/fob/store.json"))["backend"] == "systemd-creds"
    assert json.loads(machine.succeed(creds("alice", fresh)))["AccessKeyId"] == "fixture"
  '';
}
