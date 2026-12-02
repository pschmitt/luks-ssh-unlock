# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=64886fd5f336f86c526df300395601b1021461b0#64886fd5f336f86c526df300395601b1021461b0" =
    "sha256-K/jdk2d8kt6bEpJlzV+u0nyfzSXKsjxoxZme+83N+MY=";
}
