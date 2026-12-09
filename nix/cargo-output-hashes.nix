# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=3c2c1e4cb1686c97b33507406a075c5d7af2c31c#3c2c1e4cb1686c97b33507406a075c5d7af2c31c" =
    "sha256-xIFuimhJjDe34rpvjcZsrbsKTyyjB0Mufckvpc6k9eE=";
}
