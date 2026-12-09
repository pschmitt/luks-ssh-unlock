# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=46ec3947e8f9c42681e7a33a37aaeaf459f2aa71#46ec3947e8f9c42681e7a33a37aaeaf459f2aa71" =
    "sha256-AlKwB5hkNIGeVuznioD3IFO8/+JZn4FM8jCTFV1y1v0=";
}
