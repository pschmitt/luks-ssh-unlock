# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=992ae224ca4b1e45b3d7c8f9d46eaea13128ca3a#992ae224ca4b1e45b3d7c8f9d46eaea13128ca3a" =
    "sha256-/0NK80tQkW3u32YR8J50WSt3NcOvGPzhnAPh9clQFvo=";
}
