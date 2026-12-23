# Hashes of the git dependencies in Cargo.lock. With them crane fetches the
# sources at build time; without them it calls builtins.fetchGit during
# evaluation, which restricted evaluation (Circus) refuses.
{
  "git+https://github.com/pschmitt/console?rev=fadfe0171fece262095005c3d75b0ebc575b35e3#fadfe0171fece262095005c3d75b0ebc575b35e3" =
    "sha256-58lw789Qbgrj4NJ7jworf7/yj6o4B9RGYdUPclXLyQk=";
}
