# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=837e4993833391da1eb0ab19f52e9521f001352a#837e4993833391da1eb0ab19f52e9521f001352a" =
    "sha256-9UE3vwbCP1NLR14js58pcYkzrlJj1YmknxMV9cGMJwg=";
}
