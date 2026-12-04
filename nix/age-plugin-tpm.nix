{ age-plugin-tpm, callPackage }:
(age-plugin-tpm.override { age = callPackage ./age-tpm-writer.nix { }; }).overrideAttrs (previous: {
  patches = (previous.patches or [ ]) ++ [ ./age-plugin-tpm-hmac.patch ];
  vendorHash = "sha256-3mowMNt8brgxyxagoDRZpO2CFlyG2FbyPhTXnWBbWmU=";
  postPatch = (previous.postPatch or "") + ''
    mkdir -p cmd/fob-tpm
    cp ${./broker}/*.go cmd/fob-tpm/
  '';
})
