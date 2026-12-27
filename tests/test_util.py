"""Unit tests for sentinel.util text helpers at tiny and negative limits."""

import unittest

from sentinel.util import (
    bracket_host,
    format_host_port,
    is_ip,
    normalize_host,
    preview_text,
    strip_secret_keys,
    truncate,
)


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

class HostAndSecretHelperTests(unittest.TestCase):
    def test_normalize_host_strips_brackets_zone_and_trailing_dot(self):
        self.assertEqual(normalize_host("[2001:DB8::1]"), "2001:db8::1")
        self.assertEqual(normalize_host("fe80::1%eth0"), "fe80::1")
        self.assertEqual(normalize_host("Example.COM."), "example.com")
        self.assertEqual(normalize_host("bücher.example"), "xn--bcher-kva.example")
        with self.assertRaises(ValueError):
            normalize_host("[]")
        with self.assertRaises(ValueError):
            normalize_host(None)

    def test_bracket_and_port_helpers_for_ipv6_and_ipv4(self):
        self.assertEqual(bracket_host("2001:db8::1"), "[2001:db8::1]")
        self.assertEqual(format_host_port("::1", 8443), "[::1]:8443")
        self.assertEqual(format_host_port("example.com", "80"), "example.com:80")
        self.assertTrue(is_ip("127.0.0.1"))
        self.assertFalse(is_ip("localhost"))

    def test_strip_secret_keys_recurses_through_nested_containers(self):
        payload = {
            "secret_body_obj": {"password": "hunter2"},
            "_internal": "token",
            "nested": [{"keep": 1, "_drop": 2, "secret_body_obj": "x"}],
            "headers": {"Authorization": "Bearer abc", "X-Test": "ok"},
        }
        self.assertEqual(
            strip_secret_keys(payload),
            {
                "nested": [{"keep": 1}],
                "headers": {"Authorization": "Bearer abc", "X-Test": "ok"},
            },
        )

if __name__ == "__main__":
    unittest.main()
