"""Unit tests for sentinel.util text helpers at tiny and negative limits."""

import datetime as _dt
import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.util import (
    bracket_host,
    build_origin,
    format_host_port,
    is_ip,
    normalize_host,
    preview_text,
    read_json,
    sha256_bytes,
    sha256_file,
    safe_text,
    sha256_text,
    strip_secret_keys,
    truncate,
    utc_now,
    write_json,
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

    def test_preview_text_sanitizes_controls_and_invalid_utf8(self) -> None:
        raw = b"  alpha\x00beta\tgamma\r\n\x7f\xff  "
        self.assertEqual(preview_text(raw), "alpha beta gamma \ufffd")
        # The cleaned text, not the raw bytes, is what the limit truncates.
        self.assertEqual(preview_text(raw, 8), "alpha...")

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

class HostNormalizationTests(unittest.TestCase):
    def test_normalize_host_folds_case_trailing_dot_and_brackets(self) -> None:
        self.assertEqual(normalize_host("Example.COM."), "example.com")
        self.assertEqual(normalize_host("  example.com  "), "example.com")
        self.assertEqual(normalize_host("[::1]"), "::1")
        self.assertEqual(normalize_host("[FE80::1%25ETH0]"), "fe80::1")

    def test_normalize_host_converts_idna_and_keeps_unencodable_labels(self) -> None:
        self.assertEqual(normalize_host("München.de"), "xn--mnchen-3ya.de")
        # A label longer than 63 octets cannot be IDNA-encoded; the host is
        # passed through lowercased rather than raising.
        too_long = ("a" * 64) + ".example"
        self.assertEqual(normalize_host(too_long), too_long)

    def test_normalize_host_rejects_none_and_blank_values(self) -> None:
        with self.assertRaises(ValueError):
            normalize_host(None)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            normalize_host("")
        with self.assertRaises(ValueError):
            normalize_host("   ")
        with self.assertRaises(ValueError):
            normalize_host("[]")

    def test_bracket_and_format_host_port(self) -> None:
        self.assertEqual(bracket_host("Example.com"), "example.com")
        self.assertEqual(bracket_host("::1"), "[::1]")
        self.assertEqual(bracket_host("[2001:DB8::1]"), "[2001:db8::1]")
        self.assertEqual(format_host_port("2001:DB8::1", "443"), "[2001:db8::1]:443")  # type: ignore[arg-type]

    def test_build_origin_requires_http_or_https(self) -> None:
        self.assertEqual(build_origin("HTTPS", "Example.com.", 8443), "https://example.com:8443")
        self.assertEqual(build_origin("http", "::1", 8080), "http://[::1]:8080")
        for scheme in ("ftp", "file", ""):
            with self.subTest(scheme=scheme):
                with self.assertRaises(ValueError):
                    build_origin(scheme, "example.com", 80)

class StripSecretKeysTests(unittest.TestCase):
    def test_strips_private_and_secret_body_keys_recursively(self) -> None:
        raw = {
            "id": "f1",
            "secret_body_obj": {"password": "hunter2"},
            "_internal": True,
            "nested": {
                "keep": 1,
                "secret_body_obj": "inline",
                "items": [{"_token": "x", "name": "a"}, {"secret_body_obj": None}],
            },
            "pairs": ({"_drop": 1, "ok": 2}, 3),
        }
        cleaned = {
            "id": "f1",
            "nested": {"keep": 1, "items": [{"name": "a"}, {}]},
            "pairs": [{"ok": 2}, 3],
        }
        result = strip_secret_keys(raw)
        self.assertEqual(result, cleaned)
        # The input must stay untouched so in-memory credentials remain usable.
        self.assertIn("secret_body_obj", raw)
        self.assertIn("_internal", raw)


class HashingTests(unittest.TestCase):
    def test_text_and_bytes_hashes_match_reference_and_use_utf8(self) -> None:
        text = "caf\u00e9 \u2014 sentinel"
        expected = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.assertEqual(sha256_text(text), expected)
        self.assertEqual(sha256_bytes(text.encode("utf-8")), expected)
        self.assertEqual(sha256_bytes(b""), hashlib.sha256(b"").hexdigest())

    def test_sha256_file_streams_across_chunk_boundaries(self) -> None:
        # Larger than the 1 MiB read chunk so the streaming loop runs twice and
        # the remainder chunk is hashed, not dropped or duplicated.
        payload = bytes(range(256)) * 5000 + b"tail"
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "artifact.bin"
            path.write_bytes(payload)
            self.assertEqual(sha256_file(path), hashlib.sha256(payload).hexdigest())
            self.assertEqual(sha256_file(path), sha256_bytes(payload))


class JsonArtifactTests(unittest.TestCase):
    def test_write_json_creates_parents_and_uses_lf_newlines(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "dir" / "report.json"
            value = {"title": "caf\u00e9", "items": [1, 2, 3]}
            write_json(path, value)
            raw = path.read_bytes()
            # Artifact hashes must be identical on Windows and POSIX, so the
            # writer must never emit CRLF and must end with a trailing LF.
            self.assertNotIn(b"\r", raw)
            self.assertTrue(raw.endswith(b"}\n"))
            # Non-ASCII text stays readable instead of being \u-escaped.
            self.assertIn("caf\u00e9".encode("utf-8"), raw)
            self.assertEqual(read_json(path), value)

    def test_read_json_rejects_corrupt_documents(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_json(path)

class MiscHelperTests(unittest.TestCase):
    def test_is_ip_accepts_literals_and_rejects_hostnames(self) -> None:
        self.assertTrue(is_ip("127.0.0.1"))
        self.assertTrue(is_ip("::1"))
        self.assertFalse(is_ip("example.com"))
        self.assertFalse(is_ip("127.0.0.1:8080"))
        self.assertFalse(is_ip(""))

    def test_safe_text_replaces_undecodable_bytes(self) -> None:
        self.assertEqual(safe_text(b"ok\xffend"), "ok\ufffdend")
        self.assertEqual(safe_text(b"a\xe9b", encoding="latin-1"), "a\u00e9b")

    def test_utc_now_is_parseable_millisecond_utc(self) -> None:
        stamp = utc_now()
        self.assertTrue(stamp.endswith("Z"))
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
        parsed = _dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")
        self.assertLess(abs((_dt.datetime.utcnow() - parsed).total_seconds()), 5)

if __name__ == "__main__":
    unittest.main()
