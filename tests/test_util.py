"""Unit tests for sentinel.util text helpers at tiny and negative limits."""

import unittest

from sentinel.util import preview_text, truncate


class PreviewTextLimitTests(unittest.TestCase):
    def test_preview_text_never_exceeds_limit(self) -> None:
        data = b"abcdefghij"
        self.assertEqual(preview_text(data, 10), "abcdefghij")
        self.assertEqual(preview_text(data, 6), "abc...")
        # Limits below the ellipsis width used to slice with a negative index
        # and return almost the whole text followed by "...".
        self.assertEqual(preview_text(data, 3), "abc")
        self.assertEqual(preview_text(data, 2), "ab")
        self.assertEqual(preview_text(data, 1), "a")
        self.assertEqual(preview_text(data, 0), "")
        self.assertEqual(preview_text(data, -5), "")

    def test_truncate_never_exceeds_limit(self) -> None:
        self.assertIsNone(truncate(None, 5))
        self.assertEqual(truncate("abcdefghij", 10), "abcdefghij")
        self.assertEqual(truncate("abcdefghij", 6), "abc...")
        # Tiny and negative limits used to return "..." (longer than the
        # requested limit) instead of honouring it.
        self.assertEqual(truncate("abcdefghij", 3), "abc")
        self.assertEqual(truncate("abcdefghij", 2), "ab")
        self.assertEqual(truncate("abcdefghij", 1), "a")
        self.assertEqual(truncate("abcdefghij", 0), "")
        self.assertEqual(truncate("abcdefghij", -1), "")


if __name__ == "__main__":
    unittest.main()
