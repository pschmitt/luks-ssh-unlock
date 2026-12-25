# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=21622c84a7bfe0b6a11f5088da25b02c56310c14#21622c84a7bfe0b6a11f5088da25b02c56310c14" =
    "sha256-r02lXfieik3Jr1tWJ9fsZAxfMiozWOGK3mz1hXfL2ok=";
}
