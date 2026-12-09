# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=c1fd0ab004326bbcadb995976eb0b925c6b5b9fe#c1fd0ab004326bbcadb995976eb0b925c6b5b9fe" =
    "sha256-qwGHpeOC9i9K5WlD15pJpp+k431ZcaL8vXP87ws7osM=";
}
