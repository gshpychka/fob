{
  lib,
  buildGoModule,
  age-plugin-tpm,
  openssl,
}:
let
  worker = lib.fileset.toSource {
    root = ./broker;
    fileset = lib.fileset.unions [
      ./broker/server_linux.go
      ./broker/server_linux_test.go
      ./broker/peer_linux.go
      ./broker/wire.go
      ./broker/worker/main_linux.go
    ];
  };
in
buildGoModule {
  pname = "tpm-key-broker";
  # Reuse the TPM object codec and key exchange that generated the issued keys.
  inherit (age-plugin-tpm)
    version
    src
    proxyVendor
    vendorHash
    ;
  patches = [ ./tpm-key-exchange.patch ];
  postPatch = ''
    mkdir -p cmd/tpm-key-broker
    cp ${worker}/*.go ${worker}/worker/main_linux.go cmd/tpm-key-broker/
  '';
  subPackages = [ "cmd/tpm-key-broker" ];
  checkInputs = [ openssl ];
  meta = {
    description = "User-bound HPKE key operations for a TPM";
    mainProgram = "tpm-key-broker";
    platforms = lib.platforms.linux;
  };
}
