{
  lib,
  stdenv,
  buildGoModule,
  callPackage,
  systemd,
  age,
  age-plugin-se,
  fzf,
}:
let
  tpmPlugin = callPackage ./nix/age-plugin-tpm.nix { };
  tpmAge = callPackage ./nix/age-tpm-writer.nix { };
in
buildGoModule {
  pname = "fob";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./go.mod
      (lib.fileset.difference (lib.fileset.fileFilter (file: file.hasExt "go") ./.) ./nix)
    ];
  };

  # the standard library is the only dependency
  vendorHash = null;
  env.CGO_ENABLED = 0;

  ldflags = [
    "-s"
    "-w"
    "-X main.fzfPath=${lib.getExe fzf}"
    "-X github.com/gshpychka/fob/internal/store.agePath=${age}/bin/age"
    "-X github.com/gshpychka/fob/internal/store.ageKeygenPath=${age}/bin/age-keygen"
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    "-X github.com/gshpychka/fob/internal/store.tpmAgePath=${lib.getExe tpmAge}"
    "-X github.com/gshpychka/fob/internal/store.agePluginTPMPath=${lib.getExe tpmPlugin}"
    "-X github.com/gshpychka/fob/internal/store.tpmBrokerPath=${tpmPlugin}/bin/fob-tpm"
    "-X github.com/gshpychka/fob/internal/store.systemdCredsPath=${systemd}/bin/systemd-creds"
  ]
  # the Secure Enclave store exists only on macOS
  ++ lib.optionals stdenv.hostPlatform.isDarwin [
    "-X github.com/gshpychka/fob/internal/store.agePluginSEPath=${age-plugin-se}/bin/age-plugin-se"
  ];

  # the store's test seals with age
  nativeCheckInputs = [ age ];

  # the tests serve stand-ins for the AWS endpoints on the loopback interface
  __darwinAllowLocalNetworking = true;

  meta = {
    description = "Sign-in to AWS IAM Identity Center and credentials for the roles it grants";
    mainProgram = "fob";
    platforms = lib.platforms.unix;
  };
}
