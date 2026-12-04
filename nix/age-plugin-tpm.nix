{ age-plugin-tpm }:
age-plugin-tpm.overrideAttrs (previous: {
  patches = (previous.patches or [ ]) ++ [ ./age-plugin-tpm-hmac.patch ];
  postPatch = (previous.postPatch or "") + ''
    mkdir -p cmd/fob-tpm
    cp ${./broker}/*.go cmd/fob-tpm/
  '';
})
