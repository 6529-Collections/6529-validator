"""Exercise reporting offline with fixed output from a simulated validator."""

import contextlib
import hashlib
import io
import json
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

main = runpy.run_path(str(Path(__file__).with_name("check_release_download.py")))["main"]
OLD, NEW, EXCEPTION = "0.31.20", "0.31.21", "0.1.0-rc.15"
COPY = b"fixture for 0.31.20"


def feed(sequence, *versions):
    entries = []
    for version in versions:
        data = f"fixture for {version}".encode()
        entries.append({
            "version": version,
            "commit": f"commit-{version}",
            "software_id": f"id-{version}",
            "files": [{"name": "SHA256SUMS", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}],
        })
    return {"sequence": sequence, "releases": entries}


class DownloadTest(unittest.TestCase):
    def setUp(self):
        self.before = feed(100, OLD, EXCEPTION)
        self.after = feed(101, NEW, OLD, EXCEPTION)

    def report(self, *feeds, version=OLD, name="SHA256SUMS", data=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as root, patch("subprocess.run") as verify:
            cli = str(Path(root) / "validator")
            args = ["--validator", cli, "--version", version, "--name", name, "--feed", "before.json"]
            paths = ["before.json"]
            if data is None:
                args.extend(["--after-404", "after.json"])
                paths.append("after.json")
            else:
                path = Path(root) / "copy"
                path.write_bytes(data)
                args.extend(["--copy", str(path)])
            verify.side_effect = [
                subprocess.CompletedProcess([], 0, json.dumps(record).encode())
                if record is not None else subprocess.CalledProcessError(1, cli)
                for record in feeds
            ]
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(args)
            self.assertEqual(verify.call_args_list, [
                call([cli, "update", "check", "--feed", str(Path(path).absolute()), "--require-pq", "--json"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True)
                for path in paths[:len(feeds)]
            ])
        if status:
            self.assertFalse(stdout.getvalue())
            return stderr.getvalue()
        self.assertFalse(stderr.getvalue())
        return stdout.getvalue()

    def test_superseded_during_check_or_already_historical(self):
        for first in (self.before, self.after):
            result = self.report(first, self.after)
            self.assertTrue(result.startswith("HISTORICAL:"))
            self.assertIn("No file was verified", result)

    def test_current_and_explicit_exception_still_require_downloads(self):
        for version in (NEW, EXCEPTION):
            self.assertIn("still offers", self.report(self.after, self.after, version=version))

    def test_unknown_file_or_version(self):
        self.assertIn("one file", self.report(self.before, name="unknown"))
        self.assertIn("one record", self.report(self.before, version=NEW))
        self.assertIn("one record", self.report(self.before, feed(101, NEW)))

    def test_validator_rejection_stops_both_modes(self):
        self.assertIn("rejected", self.report(None, data=COPY))
        self.assertIn("rejected", self.report(None))
        self.assertIn("rejected", self.report(self.before, None))

    def test_unsafe_release_or_newest(self):
        for version in (OLD, NEW):
            self.after["unsafe_versions"] = [{"version": version, "reason": "fixture"}]
            self.assertIn("unsafe", self.report(self.before, self.after))

    def test_changed_identity_or_digest(self):
        for field in ("software_id", "commit"):
            self.after["releases"][1][field] = "changed"
            self.assertIn("changed", self.report(self.before, self.after))
            self.after = feed(101, NEW, OLD, EXCEPTION)
        self.after["releases"][1]["files"][0]["sha256"] = "0" * 64
        self.assertIn("changed", self.report(self.before, self.after))

    def test_rollback_or_conflict(self):
        self.assertIn("older", self.report(self.after, self.before))
        self.after["sequence"] = self.before["sequence"]
        self.assertIn("conflicting", self.report(self.before, self.after))

    def test_local_file_for_current_or_old_version(self):
        for first in (self.before, self.after):
            self.assertTrue(self.report(first, data=COPY).startswith("MATCH:"))
            for data in (COPY[:-1], COPY[:-1] + b"x"):
                self.assertIn("differs", self.report(first, data=data))


if __name__ == "__main__":
    unittest.main()
