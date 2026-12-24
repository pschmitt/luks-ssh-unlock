# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=9cd1f638209420350e4f846bc0f1894b5d394fea#9cd1f638209420350e4f846bc0f1894b5d394fea" =
    "sha256-o5oblQTnY4F4cQGfeMymwCNZfI6nEHvq/40ENSZWG/k=";
}
