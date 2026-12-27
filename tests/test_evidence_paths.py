"""Platform-independent safety checks for manifest artifact paths."""

import unittest

from sentinel.evidence import _unsafe_artifact_path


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


if __name__ == "__main__":
    unittest.main()
