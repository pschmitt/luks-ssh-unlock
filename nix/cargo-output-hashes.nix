# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=3ab5a8b0842c1c2e3a353506ce7eb242a2703e52#3ab5a8b0842c1c2e3a353506ce7eb242a2703e52" =
    "sha256-WMF9OAJvN7e9ux3kb+oLByRUKy6pBHGsnr1ujvWaEeI=";
}
