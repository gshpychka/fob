{ pkgs, fob }:
let
  helper = pkgs.callPackage ./age-plugin-tpm.nix { };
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
    imports = [ ./tpm-module.nix ];
    services.fob-tpm = {
      enable = true;
      user = "alice";
    };
    virtualisation.tpm.enable = true;
    users.users.alice.isNormalUser = true;
    users.users.bob.isNormalUser = true;
    environment.systemPackages = [
      fob
      pkgs.age
      pkgs.jq
    ];
  };
  # Existing installations with direct access keep their original identity format.
  nodes.direct = {
    virtualisation.tpm.enable = true;
    security.tpm2.enable = true;
    users.users.deviceuser = {
      isNormalUser = true;
      extraGroups = [ "tss" ];
    };
    environment.systemPackages = [ fob ];
  };
  nodes.plain = {
    users.users.alice.isNormalUser = true;
    environment.systemPackages = [ fob ];
  };

  testScript = ''
    import json
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("fob-tpm.socket")
    machine.wait_for_file("/dev/tpmrm0")
    machine.succeed("systemd-creds setup")
    state = "/home/alice/state"
    role = "fob creds 111111111111 Reader </dev/null"

    def as_user(user, command):
        return f"runuser -u {user} -- sh -ec {shlex.quote(command)}"

    def creds(user, state):
        return as_user(user, f"XDG_STATE_HOME={state} {role}")

    def check_record_format(node, state):
        path = f"{state}/fob/secrets/role.111111111111.Reader"
        node.succeed(f"grep -a -q '^-> p256tagv2 ' {path}")
        node.fail(f"grep -a -q '^-> p256tag ' {path}")

    for user in ["alice", "bob"]:
        machine.fail(as_user(user, "exec 4<>/dev/tpmrm0"))
        assert "tss" not in machine.succeed(f"id -nG {user}").split()
    socket = "/run/fob-tpm/broker.sock"
    assert machine.succeed(f"stat -c '%U %a' {socket}").strip() == "alice 600"
    assert machine.succeed("stat -c '%U %a' /run/fob-tpm").strip() == "root 755"

    # Check both permission boundaries. Even after the socket owner opens its
    # permissions, the worker checks the connecting kernel UID independently.
    generate = "printf '%s\\n' 1234567890abcdefghijklmnopqrstuv | ${helper}/bin/fob-tpm --fob-generate 3<&0 >/dev/null"
    machine.fail(as_user("bob", generate))
    machine.succeed(as_user("alice", f"chmod 666 {socket}"))
    machine.fail(as_user("bob", generate))
    machine.succeed(as_user("alice", f"chmod 600 {socket}"))

    machine.succeed(as_user("alice", "${seed}/bin/seed " + state + "/fob"))
    check_record_format(machine, state)
    assert machine.succeed(f"head -n1 {state}/fob/key").strip() == "FOB-TPM-2"
    assert json.loads(machine.succeed(f"cat {state}/fob/store.json"))["backend"] == "tpm"
    assert json.loads(machine.succeed(creds("alice", state)))["AccessKeyId"] == "fixture"
    machine.succeed(as_user("alice", "test ! -r /var/lib/fob-tpm/broker.key"))

    # A project can provision a key straight into its secret manager.
    standalone = "/home/alice/keygen"
    issued = "/home/alice/provisioned.key"
    machine.succeed(as_user("alice", f"umask 077; XDG_STATE_HOME={standalone} fob keygen tpm --json > {issued}.json"))
    machine.succeed(as_user("alice", f"""umask 077; jq -e -s -j 'select(length == 1) | .[0] | select(type == "string")' {issued}.json > {issued}"""))
    assert machine.succeed(f"head -n1 {issued}").strip() == "FOB-TPM-2"
    machine.succeed(f"test ! -e {standalone}/fob")
    seeded = f'export FOB_STORE_KEY="$(cat {issued})" XDG_STATE_HOME={standalone}'
    machine.succeed(as_user("alice", f"{seeded}; ${seed}/bin/seed {standalone}/fob"))
    assert json.loads(machine.succeed(as_user("alice", f"{seeded}; {role}")))["AccessKeyId"] == "fixture"
    machine.succeed(f"test ! -e {standalone}/fob/key")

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

    # Bob has a readable copy of every store file, including the wrapper.
    machine.succeed(f"cp -r {state} /home/bob/state && chown -R bob:users /home/bob/state")
    machine.succeed(as_user("bob", "test -r /home/bob/state/fob/key"))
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

    # Losing the device or the broker fails closed for existing and new stores.
    machine.succeed("chmod 000 /dev/tpmrm0")
    machine.fail(as_user("alice", f"XDG_STATE_HOME={state} {role} > {state}/output"))
    machine.succeed(f"test ! -s {state}/output")
    assert json.loads(machine.succeed(f"cat {state}/fob/store.json"))["backend"] == "tpm"

    fresh = "/home/alice/device-offline"
    machine.fail(as_user("alice", "${seed}/bin/seed " + fresh + "/fob"))
    assert json.loads(machine.succeed(f"cat {fresh}/fob/store.json"))["backend"] == "tpm"
    machine.succeed("chmod 660 /dev/tpmrm0")
    machine.succeed("systemctl stop fob-tpm.socket")
    machine.fail(creds("alice", state))
    machine.fail(as_user("alice", f"fob keygen tpm --json > {issued}.failed"))
    machine.succeed(f"test ! -s {issued}.failed")
    fresh = "/home/alice/broker-offline"
    machine.fail(as_user("alice", "${seed}/bin/seed " + fresh + "/fob"))
    assert json.loads(machine.succeed(f"cat {fresh}/fob/store.json"))["backend"] == "tpm"
    machine.succeed("systemctl start fob-tpm.socket")
    assert json.loads(machine.succeed(creds("alice", state)))["AccessKeyId"] == "fixture"
    # An interrupted first enrollment left only store.json. The newly issued
    # environment key can now complete that store without deleting its marker.
    resumed_project = f'export FOB_STORE_KEY="$(cat {issued})" XDG_STATE_HOME={fresh}'
    machine.succeed(as_user("alice", f"{resumed_project}; ${seed}/bin/seed {fresh}/fob"))
    assert json.loads(machine.succeed(as_user("alice", f"{resumed_project}; {role}")))["AccessKeyId"] == "fixture"
    assert json.loads(machine.succeed(f"cat {fresh}/fob/store.json"))["environmentKey"] is True
    machine.succeed(f"test ! -e {fresh}/fob/key")
    machine.shutdown()

    direct.wait_for_unit("multi-user.target")
    direct.wait_for_file("/dev/tpmrm0")
    direct.succeed("systemd-creds setup")
    legacy_tpm = "/home/deviceuser/state"
    direct.succeed(as_user("deviceuser", "${seed}/bin/seed " + legacy_tpm + "/fob"))
    check_record_format(direct, legacy_tpm)
    assert direct.succeed(f"head -n1 {legacy_tpm}/fob/key").strip() == "FOB-TPM-1"
    assert json.loads(direct.succeed(creds("deviceuser", legacy_tpm)))["AccessKeyId"] == "fixture"
    direct.shutdown()

    plain.wait_for_unit("multi-user.target")
    plain.succeed("test ! -e /dev/tpmrm0 && test ! -e /etc/fob/tpm-broker")
    plain.succeed("systemd-creds setup")
    plain.succeed(as_user("alice", "${seed}/bin/seed " + state + "/fob"))
    assert json.loads(plain.succeed(f"cat {state}/fob/store.json"))["backend"] == "systemd-creds"
    assert json.loads(plain.succeed(creds("alice", state)))["AccessKeyId"] == "fixture"
  '';
}
