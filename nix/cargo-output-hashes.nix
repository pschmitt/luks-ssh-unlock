# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=83fa1bf80c9bf9ed330aef3252cad75297e6d717#83fa1bf80c9bf9ed330aef3252cad75297e6d717" =
    "sha256-N5FKcJ5hyxYbeOV6IJq5eJwkqyNKpYrovTGsT9NLcTY=";
}
