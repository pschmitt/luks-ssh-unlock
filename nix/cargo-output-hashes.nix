# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=6a48657b720e7e77cce2c752194290b1333d6125#6a48657b720e7e77cce2c752194290b1333d6125" =
    "sha256-4263DdoqPN0VEUIwM/9+qc+HOcjjPfro9TxOJccDyTU=";
}
