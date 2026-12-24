#!/usr/bin/env python3
"""Exercise the restricted controller account's read-only status protocol."""

import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

RECEIVER = Path(os.environ.get("CHECKSUM_RECEIVER", Path(__file__).parents[1] / "nix/checksum-receiver.py"))


class StatusOnlyTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.destination = Path(self.temporary.name) / "target" / "initrd-checksum"
        self.destination.mkdir(parents=True)
        (self.destination / "checksum").write_bytes(b"baseline")
        (self.destination / "checksum.sig").write_bytes(b"signature")
        self.holds = self.destination.parent / "holds"
        self.holds.mkdir()
        self.hashes = [
            hashlib.sha256((self.destination / name).read_bytes()).hexdigest()
            for name in ("checksum", "checksum.sig")
        ]

    def run_receiver(self, command, content=b""):
        return subprocess.run(
            [sys.executable, str(RECEIVER), str(self.destination), "target", "status-only", str(self.holds), "target.example.com"],
            input=content,
            capture_output=True,
            env={**os.environ, "SSH_ORIGINAL_COMMAND": command},
            check=False,
        )

    def test_a_hold_under_either_name_refuses_the_check(self):
        check = "check " + " ".join(self.hashes)
        for name in ("target", "target.example.com"):
            hold = self.holds / f"{name}.json"
            # Not valid JSON: it still counts as a hold.
            hold.write_text("secret-reason")
            result = self.run_receiver(check)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"on hold", result.stderr)
            self.assertNotIn(b"secret-reason", result.stderr)
            hold.unlink()
        (self.holds / "other.json").write_text("{}")
        self.assertEqual(self.run_receiver(check).returncode, 0)

    def test_matching_files_succeed(self):
        self.assertEqual(self.run_receiver("check " + " ".join(self.hashes)).returncode, 0)

    def test_wrong_or_missing_baseline_fails(self):
        self.assertNotEqual(self.run_receiver("check " + "0" * 64 + " " + self.hashes[1]).returncode, 0)
        (self.destination / "checksum.sig").unlink()
        self.assertNotEqual(self.run_receiver("check " + " ".join(self.hashes)).returncode, 0)

    def test_upload_and_commands_are_rejected(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name in ("checksum", "checksum.sig", "meta.json"):
                content = b"replacement"
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                tar.addfile(entry, io.BytesIO(content))
        self.assertNotEqual(self.run_receiver("ignored", archive.getvalue()).returncode, 0)
        self.assertEqual((self.destination / "checksum").read_bytes(), b"baseline")
        self.assertNotEqual(self.run_receiver("check invalid").returncode, 0)

    def test_symlink_is_rejected(self):
        (self.destination / "checksum").unlink()
        (self.destination / "checksum").symlink_to(self.destination / "checksum.sig")
        self.assertNotEqual(self.run_receiver("check " + " ".join(self.hashes)).returncode, 0)

    def test_fifo_is_rejected_without_blocking(self):
        (self.destination / "checksum").unlink()
        os.mkfifo(self.destination / "checksum")
        self.assertNotEqual(self.run_receiver("check " + " ".join(self.hashes)).returncode, 0)


if __name__ == "__main__":
    unittest.main()
