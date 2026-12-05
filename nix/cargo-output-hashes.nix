# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=4bfaffea5fa6b2dd6c278642605e54a7c574441a#4bfaffea5fa6b2dd6c278642605e54a7c574441a" =
    "sha256-KYpisxsvoZDYJxwCmuG6iri7hTF9XjtJpvaPrjx/G/g=";
}
