{ age-plugin-tpm }:
age-plugin-tpm.overrideAttrs (previous: {
  patches = (previous.patches or [ ]) ++ [ ./age-plugin-tpm-hmac.patch ];
})
