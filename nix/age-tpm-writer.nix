{ age, fetchFromGitHub }:

age.overrideAttrs (
  final: _: {
    version = "1.4.0";
    src = fetchFromGitHub {
      owner = "FiloSottile";
      repo = "age";
      tag = "v${final.version}";
      hash = "sha256-nigbTdhVWlG9Hc6zuMg2Fdxub3AxMul9YIlV1yGhKtA=";
    };
    vendorHash = "sha256-cNh9U7OjoxewskX/+Ezln+U7p44g2h+Zx1dVKAaK6Ww=";
  }
)
