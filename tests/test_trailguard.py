import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import trailguard

PROGRAM = Path(__file__).resolve().parents[1] / "trailguard.py"
HELLO_HASH = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
EMPTY_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class TrailGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "build"
        self.root.mkdir()
        self.manifest = self.base / "expected.json"

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(PROGRAM), *map(str, args)],
            text=True, capture_output=True, timeout=8,
        )

    def snapshot(self):
        result = self.run_cli("snapshot", self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.manifest.write_text(result.stdout, encoding="utf-8")
        return json.loads(result.stdout)

    def verify(self):
        return self.run_cli("verify", self.root, self.manifest)

    def test_snapshot_exact_hash_and_order(self):
        (self.root / "z").write_bytes(b"")
        (self.root / "a").mkdir()
        (self.root / "a" / "hello").write_bytes(b"hello")
        expected = {"schema": 1, "files": [
            {"path": "a/hello", "size": 5, "sha256": HELLO_HASH},
            {"path": "z", "size": 0, "sha256": EMPTY_HASH},
        ]}
        self.assertEqual(self.snapshot(), expected)
        self.assertEqual(self.run_cli("snapshot", self.root).stdout, self.manifest.read_text())

    def test_unchanged_tree_pass(self):
        (self.root / "hello").write_bytes(b"hello")
        self.snapshot()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "schema": 1, "status": "pass", "missing": [], "unexpected": [],
            "modified": [], "unchanged": ["hello"],
        })

    def test_drift_reports_all_classes_and_nonzero(self):
        for name in ("gone", "changed", "same"):
            (self.root / name).write_bytes(b"hello")
        self.snapshot()
        (self.root / "gone").unlink()
        (self.root / "changed").write_bytes(b"world")
        (self.root / "new").write_bytes(b"x")
        result = self.verify()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "schema": 1, "status": "fail", "missing": ["gone"],
            "unexpected": ["new"], "modified": ["changed"], "unchanged": ["same"],
        })

    def test_empty_tree_is_deterministic(self):
        self.assertEqual(self.snapshot(), {"schema": 1, "files": []})
        self.assertEqual(self.verify().returncode, 0)

    def test_root_must_be_directory(self):
        (self.root / "file").write_bytes(b"hello")
        result = self.run_cli("snapshot", self.root / "file")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(json.loads(result.stderr)["status"], "error")

    def test_invalid_manifest_schema_and_paths_fail_closed(self):
        self.snapshot()
        invalid_entries = [
            {"path": "../elsewhere", "size": 0, "sha256": EMPTY_HASH},
            {"path": "/etc/file", "size": 0, "sha256": EMPTY_HASH},
            {"path": "dir//file", "size": 0, "sha256": EMPTY_HASH},
            {"path": "a/./b", "size": 0, "sha256": EMPTY_HASH},
            {"path": "a\\b", "size": 0, "sha256": EMPTY_HASH},
            {"path": "C:filename", "size": 0, "sha256": EMPTY_HASH},
            {"path": "x", "size": True, "sha256": EMPTY_HASH},
            {"path": "x", "size": -1, "sha256": EMPTY_HASH},
            {"path": "x", "size": 0, "sha256": "abc"},
            {"path": "x", "size": 0, "sha256": EMPTY_HASH, "secret": "ignore"},
        ]
        for entry in invalid_entries:
            with self.subTest(entry=entry):
                self.manifest.write_text(json.dumps({"schema":1, "files":[entry]}))
                result = self.verify()
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
        for raw in ('{"schema":1,"schema":1,"files":[]}', '{"schema":true,"files":[]}',
                    '{"schema":2,"files":[]}', '{"schema":1,"files":[null]}',
                    '{"schema":1,"files":[],"extra":0}', "[]", "not json"):
            with self.subTest(raw=raw):
                self.manifest.write_text(raw)
                self.assertEqual(self.verify().returncode, 2)

    def test_duplicate_paths_refused(self):
        entry = {"path": "x", "size": 0, "sha256": EMPTY_HASH}
        self.manifest.write_text(json.dumps({"schema":1, "files":[entry, entry]}))
        self.assertEqual(self.verify().returncode, 2)

    def test_symlink_file_and_directory_fail_closed(self):
        external = self.base / "outside"
        external.mkdir()
        (external / "secret").write_bytes(b"PRIVATE-EXTERNAL-TEST")
        for source in (external / "secret", external):
            link = self.root / "link"
            link.symlink_to(source)
            result = self.run_cli("snapshot", self.root)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("PRIVATE-EXTERNAL-TEST", result.stdout + result.stderr)
            link.unlink()

    def test_hardlink_and_fifo_refused_without_blocking(self):
        original = self.base / "outside"
        original.write_bytes(b"private")
        link = self.root / "hard"
        os.link(original, link)
        self.assertEqual(self.run_cli("snapshot", self.root).returncode, 2)
        link.unlink()
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        result = self.run_cli("snapshot", self.root)
        self.assertEqual(result.returncode, 2)

    def test_root_symlink_refused(self):
        sibling = self.base / "alias"
        sibling.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_cli("snapshot", sibling).returncode, 2)

    def test_large_sparse_file_rejected_before_hashing(self):
        with (self.root / "large").open("wb") as file:
            file.truncate(100 * 1024 * 1024 + 1)
        self.assertEqual(self.run_cli("snapshot", self.root).returncode, 2)

    def test_manifest_symlink_refused(self):
        target = self.base / "source.json"
        target.write_text('{"schema":1,"files":[]}')
        self.manifest.symlink_to(target)
        self.assertEqual(self.verify().returncode, 2)

    def test_bad_filename_refused(self):
        (self.root / "bad\\name").write_bytes(b"hello")
        self.assertEqual(self.run_cli("snapshot", self.root).returncode, 2)

    def test_manifest_inside_root_cannot_pass(self):
        self.manifest = self.root / "expected.json"
        self.manifest.write_text('{"schema":1,"files":[]}')
        self.assertEqual(self.verify().returncode, 2)

    def test_missing_file_manifest_is_error(self):
        result = self.verify()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(json.loads(result.stderr)["status"], "error")


    def test_impossible_file_parent_path_refused(self):
        records = [
            {"path": "a", "size": 0, "sha256": EMPTY_HASH},
            {"path": "a/b", "size": 0, "sha256": EMPTY_HASH},
        ]
        self.manifest.write_text(json.dumps({"schema":1,"files":records}))
        self.assertEqual(self.verify().returncode, 2)

    def test_own_snapshot_cannot_exceed_manifest_size_limit(self):
        (self.root / "hello").write_bytes(b"hello")
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(trailguard, "MAX_MANIFEST_BYTES", 32):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = trailguard.main(["snapshot", str(self.root)])
        self.assertEqual(code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(json.loads(stderr.getvalue())["status"], "error")

    def test_symlink_ancestor_refused(self):
        nested = self.root / "nested"
        nested.mkdir()
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_cli("snapshot", alias / "nested").returncode, 2)

    def test_explicit_parent_traversal_not_normalized(self):
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        raw = str(alias) + "/../build"
        result = self.run_cli("snapshot", raw)
        self.assertEqual(result.returncode, 2)
        self.snapshot()
        result = self.run_cli("verify", self.root, str(alias) + "/../expected.json")
        self.assertEqual(result.returncode, 2)

    def test_double_slash_root_rejected_before_filesystem_access(self):
        # No actual root inspection: assert the directory opener is never invoked.
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(trailguard, "open_directory", side_effect=AssertionError("unexpected scan")):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = trailguard.main(["snapshot", "//"])
        self.assertEqual(result, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(json.loads(stderr.getvalue())["status"], "error")

    def test_double_slash_containment_ambiguity_refused(self):
        manifest = self.root / "expected.json"
        manifest.write_text('{"schema":1,"files":[]}')
        result = self.run_cli("verify", "/" + str(self.root), "/" + str(manifest))
        self.assertEqual(result.returncode, 2)

    def test_depth_bound_refused(self):
        path = self.root
        for _ in range(trailguard.MAX_DEPTH + 1):
            path = path / "a"
            path.mkdir()
        self.assertEqual(self.run_cli("snapshot", self.root).returncode, 2)

    def test_manifest_size_limit_refused(self):
        with self.manifest.open("wb") as file:
            file.truncate(trailguard.MAX_MANIFEST_BYTES + 1)
        self.assertEqual(self.verify().returncode, 2)

    def test_unsafe_candidate_cannot_return_partial_pass(self):
        (self.root / "a").write_bytes(b"hello")
        self.snapshot()
        (self.root / "link").symlink_to(self.manifest)
        result = self.verify()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
