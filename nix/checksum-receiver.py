#!/usr/bin/env python3
"""Receive one client's bounded checksum archive through a forced SSH command."""

import fcntl
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

MAX_ARCHIVE = 16 * 1024 * 1024
FILES = ("checksum", "checksum.sig", "meta.json")


def file_hash(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVE:
            raise ValueError("invalid baseline file")
        return hashlib.file_digest(source, "sha256").hexdigest()


def blocked_by_hold(holds_dir, names):
    """Is there a hold file for one of the names?

    Fails closed like the unlocker: only a missing file means "no hold". One
    that is corrupt or cannot be looked up counts as a hold.
    """
    for name in names:
        try:
            os.lstat(holds_dir / f"{name}.json")
        except FileNotFoundError:
            continue
        except OSError:
            return True
        return True
    return False


def main():
    destination = Path(sys.argv[1])
    instance = sys.argv[2]
    allow_push = sys.argv[3] == "push"
    holds_dir = Path(sys.argv[4])
    hostname = sys.argv[5]
    command = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if command.startswith("check "):
        parts = command.split()
        if len(parts) != 3 or any(not re.fullmatch(r"[0-9a-f]{64}", part) for part in parts[1:]):
            raise ValueError("invalid baseline check")
        # The target asks this before it reboots. A held target would stay
        # locked, so do not confirm. It may be compromised: it learns that it
        # is on hold, not why.
        if blocked_by_hold(holds_dir, (instance, hostname)):
            raise ValueError("this target is on hold and would not be unlocked")
        lock = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_SH)
            actual = [file_hash(destination / name) for name in FILES[:2]]
            if actual != parts[1:]:
                raise ValueError("baseline has not been collected")
        finally:
            os.close(lock)
        return
    if not allow_push:
        raise ValueError("baseline submission is disabled")
    archive = sys.stdin.buffer.read(MAX_ARCHIVE + 1)
    if len(archive) > MAX_ARCHIVE:
        raise ValueError("checksum archive exceeds the size limit")

    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        members = tar.getmembers()
        if len(members) != len(FILES) or {m.name for m in members} != set(FILES):
            raise ValueError("checksum archive must contain exactly the three expected files")
        if any(not m.isfile() or m.size == 0 for m in members):
            raise ValueError("checksum archive contains an invalid file")

        with tempfile.TemporaryDirectory(prefix=".push.", dir=destination) as temp:
            temp = Path(temp)
            for member in members:
                source = tar.extractfile(member)
                if source is None:
                    raise ValueError("cannot read checksum archive member")
                with source, (temp / member.name).open("xb") as output:
                    while chunk := source.read(65536):
                        output.write(chunk)

            # The controller's polling fetch locks the same parent directory.
            lock = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                # Do not leave a disconnected SSH session queued behind a
                # fetch: it could otherwise publish an old baseline later.
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                (destination / "checksum.sig").unlink(missing_ok=True)
                for name in FILES:
                    os.replace(temp / name, destination / name)
            finally:
                os.close(lock)

    subprocess.run(
        ["@logger@", "-t", f"luks-ssh-unlock-push-{instance}", "Received signed initrd baseline"],
        check=False,
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError) as error:
        print(f"luks-ssh-unlock: checksum receiver: {error}", file=sys.stderr)
        sys.exit(1)
