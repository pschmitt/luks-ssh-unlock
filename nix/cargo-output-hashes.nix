# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=f2206967d585e54dadd3d93437796cea8f5e8381#f2206967d585e54dadd3d93437796cea8f5e8381" =
    "sha256-B4GsH/h1rlDo8BG2DRTEDz94qJTX8qEeRHBJ5Uv0uHk=";
}
