#!/usr/bin/env bash
# Pin console-core to a console commit (default: the head of console's main).
# Updates Cargo.toml, Cargo.lock, nix/cargo-output-hashes.nix and the console
# flake input together, so the cargo pin, the Nix source hash and the Nix
# build cannot drift apart.

usage() {
  echo "Usage: $(basename "$0") [-h|--help] [REV]"
  echo
  echo "Pin console-core to REV (default: the head of console's main)."
  echo "Prints the new revision, or nothing when it is already pinned."
}

REPO_URL="https://github.com/pschmitt/console"

current_rev() {
  sed -nE 's|^console-core = .*rev = "([0-9a-f]{40})".*|\1|p' Cargo.toml
}

remote_head() {
  git ls-remote "$REPO_URL" refs/heads/main | cut -f1
}

source_hash() {
  local rev="$1"
  nix flake prefetch --json "git+${REPO_URL}?rev=${rev}" | jq -er .hash
}

pin() {
  local old="$1"
  local new="$2"
  local hash
  hash="$(source_hash "$new")" || return 1
  sed -i "s/${old}/${new}/g" Cargo.toml Cargo.lock nix/cargo-output-hashes.nix || return 1
  # Only the console entry: from its key to the end of its hash line.
  sed -i -E "\\#pschmitt/console\\?rev=#,/;/ s#\"sha256-[A-Za-z0-9+/=]+\";#\"${hash}\";#" \
    nix/cargo-output-hashes.nix || return 1
  # Pick up dependencies console-core gained or dropped.
  cargo update --package console-core >&2 || return 1
  # The Nix build takes console-core from the console flake input.
  nix flake lock --override-input console "github:pschmitt/console/${new}" >&2 || return 1
}

main() {
  local rev
  while [[ $# -gt 0 ]]
  do
    case "$1" in
      -h|--help)
        usage
        return 0
        ;;
      -*)
        usage >&2
        return 2
        ;;
      *)
        rev="$1"
        shift
        ;;
    esac
  done

  cd "$(dirname "$0")/.." || return 1

  local old
  old="$(current_rev)"
  if [[ -z "$old" ]]
  then
    echo "cannot find the console-core rev in Cargo.toml" >&2
    return 1
  fi
  if [[ -z "$rev" ]]
  then
    rev="$(remote_head)" || return 1
  fi
  if [[ ! "$rev" =~ ^[0-9a-f]{40}$ ]]
  then
    echo "not a full commit hash: ${rev}" >&2
    return 2
  fi
  if [[ "$rev" == "$old" ]]
  then
    return 0
  fi

  pin "$old" "$rev" || return 1
  echo "$rev"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]
then
  main "$@"
  exit "$?"
fi

# vim: set ft=sh et ts=2 sw=2 :
