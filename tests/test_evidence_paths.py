"""Platform-independent safety checks for manifest artifact paths."""

import unittest

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.evidence import _unsafe_artifact_path, build_manifest, verify_run


class ArtifactPathSafetyTests(unittest.TestCase):
    def test_plain_relative_artifact_paths_are_allowed(self) -> None:
        for path in (
            "evidence/F-001.json",
            "nested/dir/file.txt",
            "file..name.json",
            "..../odd.txt",
        ):
            with self.subTest(path=path):
                self.assertFalse(_unsafe_artifact_path(path))

    def test_absolute_unc_drive_and_parent_paths_are_rejected(self) -> None:
        for path in (
            "",
            "bad\x00name",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:/Windows/win.ini",
            "c:relative.txt",
            "\\\\server\\share\\file.txt",
            "//server/share/file.txt",
            "../outside.json",
            "evidence/../../outside.json",
            "evidence\\..\\..\\outside.json",
            "evidence/..",
        ):
            with self.subTest(path=path):
                self.assertTrue(_unsafe_artifact_path(path))


class DuplicateArtifactEntriesTests(unittest.TestCase):
    def test_verify_run_rejects_duplicate_artifact_entries(self) -> None:
        with TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "result.json").write_text('{"ok": true}', encoding="utf-8")
            manifest = build_manifest(run_dir, "run-dup")
            manifest["artifacts"].append(dict(manifest["artifacts"][0]))
            (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            report = verify_run(run_dir)

            self.assertFalse(report["ok"])
            self.assertEqual(report["checked"], 1)
            self.assertTrue(
                any("duplicate artifact entry" in issue for issue in report["issues"]),
                report["issues"],
            )

if __name__ == "__main__":
    unittest.main()
