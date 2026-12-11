# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=13b8d4aee5ff867256e1479a6ddbb2b2175ec21a#13b8d4aee5ff867256e1479a6ddbb2b2175ec21a" =
    "sha256-Bstubi+ch3Myg0yJGcKv2k7X4lWW7d9yCFIHqV+Moic=";
}
