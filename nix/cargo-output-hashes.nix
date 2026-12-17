# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=759f474a5cb672f30654c7f7e28e425c1dd49c3e#759f474a5cb672f30654c7f7e28e425c1dd49c3e" =
    "sha256-U3piaOYyyrujEZs5s7tQaiFKRfcScYNIFVtjiQjPRbE=";
}
