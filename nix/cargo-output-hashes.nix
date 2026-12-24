# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=e6bd30d0ad08bdb56877520b29369d4f68668a81#e6bd30d0ad08bdb56877520b29369d4f68668a81" =
    "sha256-U3qS45edr/cdAOLVYaoRxueSrfLeMJefDQfY04gB6ws=";
}
