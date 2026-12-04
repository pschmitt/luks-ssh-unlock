# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=a52698428aecbb8791768e0ddbf9278205452130#a52698428aecbb8791768e0ddbf9278205452130" =
    "sha256-HOcvzw6M6QMFDPuME7FWo1NN/n+ZM98wmXwfDLv6Rf8=";
}
