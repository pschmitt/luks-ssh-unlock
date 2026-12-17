# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=81f0521833deba4b4ad42e28a70084098fd0ec5b#81f0521833deba4b4ad42e28a70084098fd0ec5b" =
    "sha256-2JEkrZ4ixmgImFOSUFXPgIHE2YkIn78iViZRhYwxbUI=";
}
