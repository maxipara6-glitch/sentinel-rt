"""Edge cases for CSP frame-ancestors detection in the missing-headers check."""

import unittest

from sentinel.checks import CheckContext
from sentinel.checks import headers as headers_plugin

def _endpoint(*csp_values, extra_headers=()):
    headers = [("Content-Security-Policy", value) for value in csp_values]
    headers.extend(
        [
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
            *extra_headers,
        ]
    )
    return {
        "probe_url": "https://example.test/",
        "scheme": "https",
        "status": 200,
        "headers": headers,
    }

def _titles(endpoint):
    ctx = CheckContext(scope=None, requester=None, state={}, web_endpoints=[endpoint])
    return [finding["title"] for finding in headers_plugin.run(ctx)]

class CspFrameAncestorsDirectiveTests(unittest.TestCase):
    def test_substring_in_another_directive_does_not_suppress(self) -> None:
        # "frame-ancestors" only appears inside a report-uri path and a nonce
        # value, so no browser restricts framing and X-Frame-Options is still
        # required.
        for csp in (
            "default-src 'self'; report-uri /csp/frame-ancestors",
            "default-src 'self'; script-src 'nonce-frame-ancestors'",
            "default-src 'self'; report-to frame-ancestors-endpoint",
        ):
            with self.subTest(csp=csp):
                titles = _titles(_endpoint(csp))
                self.assertIn("Missing X-Frame-Options header", titles)

    def test_valueless_frame_ancestors_token_does_not_suppress(self) -> None:
        # A directive without a source list is ignored by browsers.
        for csp in ("default-src 'self'; frame-ancestors", "frame-ancestors ; default-src 'self'"):
            with self.subTest(csp=csp):
                titles = _titles(_endpoint(csp))
                self.assertIn("Missing X-Frame-Options header", titles)

    def test_real_directive_still_suppresses_regardless_of_case_or_spacing(self) -> None:
        for csp in (
            "default-src 'self'; frame-ancestors 'none'",
            "DEFAULT-SRC 'self'; FRAME-ANCESTORS 'self' https://example.test",
            "  frame-ancestors\thttps://example.test  ",
            "frame-ancestors *",
        ):
            with self.subTest(csp=csp):
                titles = _titles(_endpoint(csp))
                self.assertNotIn("Missing X-Frame-Options header", titles)

    def test_second_csp_header_is_considered(self) -> None:
        # Multiple CSP headers are each enforced by browsers, so an enforcing
        # directive in the second header covers framing even when the first
        # header has no frame-ancestors at all.
        endpoint = _endpoint(
            "default-src 'self'",
            "default-src 'self'; frame-ancestors 'none'",
        )
        titles = _titles(endpoint)
        self.assertNotIn("Missing X-Frame-Options header", titles)

    def test_helper_rejects_empty_and_non_enforcing_values(self) -> None:
        self.assertFalse(headers_plugin._csp_has_frame_ancestors(""))
        self.assertFalse(headers_plugin._csp_has_frame_ancestors("default-src 'self'"))
        self.assertTrue(headers_plugin._csp_has_frame_ancestors("frame-ancestors 'none'"))

if __name__ == "__main__":
    unittest.main()
