# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=b0e6f0cdf9f4c70ebf10017e5daa4796c6ff2c4c#b0e6f0cdf9f4c70ebf10017e5daa4796c6ff2c4c" =
    "sha256-tk92HoSnzGqDZAi57L1QYeueiI2fcaEUShfRQTFFYV0=";
}
