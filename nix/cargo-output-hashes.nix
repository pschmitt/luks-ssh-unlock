# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=61b8b0f377f13de1153b35f6a9ef617f385ddbe2#61b8b0f377f13de1153b35f6a9ef617f385ddbe2" =
    "sha256-DSUZJHDpWwJZaqZ3FjtxtqTldQIihbzV4HE8t9kYNZs=";
}
