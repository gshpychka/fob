{
  age-plugin-tpm,
  callPackage,
  lib,
}:
let
  client = lib.fileset.toSource {
    root = ./broker;
    fileset = lib.fileset.unions [
      ./broker/main_linux.go
      ./broker/client_linux.go
      ./broker/client_linux_test.go
      ./broker/peer_linux.go
      ./broker/wire.go
    ];
  };
in
(age-plugin-tpm.override { age = callPackage ./age-tpm-writer.nix { }; }).overrideAttrs (previous: {
  patches = (previous.patches or [ ]) ++ [
    ./tpm-key-exchange.patch
    ./age-plugin-tpm.patch
  ];
  vendorHash = "sha256-3mowMNt8brgxyxagoDRZpO2CFlyG2FbyPhTXnWBbWmU=";
  postPatch = (previous.postPatch or "") + ''
    mkdir -p cmd/fob-tpm
    cp ${client}/*.go cmd/fob-tpm/
  '';
})
