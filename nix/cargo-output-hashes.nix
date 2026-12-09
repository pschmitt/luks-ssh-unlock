# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=7b9efa4e8c6687eb441ef56080f4052bbbb2c2d2#7b9efa4e8c6687eb441ef56080f4052bbbb2c2d2" =
    "sha256-fJJ4QdG8AHCcE1qgDAifqeYphV+i6cNy6XE25y6WVhY=";
}
