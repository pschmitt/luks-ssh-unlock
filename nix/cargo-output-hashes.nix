# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=47a1a70c4b29b5db535edd16dcb530b0a0291223#47a1a70c4b29b5db535edd16dcb530b0a0291223" =
    "sha256-ouU6ydI61k9YcTSpSBnHD2STjPd5lYAu8AZ65oVYM7s=";
}
