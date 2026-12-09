# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=9b2dcb3db3db9d79d8469470e9771f0046749754#9b2dcb3db3db9d79d8469470e9771f0046749754" =
    "sha256-uh7rcMqxlXrZ0S8OEVi3IBCBjjYfYedr3b1rz6IRKfE=";
}
