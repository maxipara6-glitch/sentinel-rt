"""Unit tests for AuditLog persistence and finding row helpers."""

import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.audit import AuditLog
from sentinel.cvss import CVSSError
from sentinel.findings import finding_log_row, make_finding


class AuditLogTests(unittest.TestCase):
    def test_append_assigns_sequence_and_keeps_field_order(self) -> None:
        log = AuditLog()
        first = log.append(action="request", target="https://example.test")
        second = log.append(action="refusal", timestamp="2026-01-02T03:04:05.000Z", reason="out of scope")
        self.assertEqual(list(first.keys()), ["seq", "timestamp", "action", "target"])
        self.assertEqual(first["seq"], 1)
        self.assertEqual(second["seq"], 2)
        self.assertTrue(first["timestamp"].endswith("Z"))
        # A caller-supplied timestamp is kept verbatim.
        self.assertEqual(second["timestamp"], "2026-01-02T03:04:05.000Z")
        self.assertNotIn("reason", first)

    def test_caller_supplied_seq_cannot_override_sequence_number(self) -> None:
        log = AuditLog()
        first = log.append(action="request", seq=99)
        second = log.append(action="request", seq=1)
        self.assertEqual(first["seq"], 1)
        self.assertEqual(second["seq"], 2)
        self.assertEqual([item["seq"] for item in log.entries], [1, 2])
        self.assertEqual(list(first.keys())[:2], ["seq", "timestamp"])

    def test_snapshot_returns_copies_not_live_entries(self) -> None:
        log = AuditLog()
        log.append(action="request")
        snap = log.snapshot()
        self.assertEqual(len(snap), 1)
        snap[0]["action"] = "tampered"
        snap.append({"seq": 99})
        self.assertEqual(log.entries[0]["action"], "request")
        self.assertEqual(len(log.snapshot()), 1)

    def test_concurrent_appends_get_unique_sequence_numbers(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path)
            try:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(lambda i: log.append(action="request", worker=i), range(50)))
            finally:
                log.close()
            self.assertEqual(sorted(item["seq"] for item in results), list(range(1, 51)))
            self.assertEqual(sorted(item["seq"] for item in log.entries), list(range(1, 51)))
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 50)
            self.assertEqual(sorted(json.loads(line)["seq"] for line in lines), list(range(1, 51)))

    def test_file_backend_flushes_each_entry_as_jsonl(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "audit.jsonl"
            log = AuditLog(path)
            log.append(action="request", note="caf\u00e9")
            log.append(action="refusal", detail={"code": 403})
            # Entries must already be on disk before close().
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0]), log.entries[0])
            self.assertEqual(json.loads(lines[1])["detail"], {"code": 403})
            self.assertIn("caf\u00e9", lines[0])
            log.close()
            log.close()  # closing twice is a no-op
            # Appending after close keeps working in memory without raising.
            after = log.append(action="request")
            self.assertEqual(after["seq"], 3)
            self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 2)


class FindingHelperTests(unittest.TestCase):
    def test_make_finding_scores_vector_and_defaults_collections(self) -> None:
        finding = make_finding(
            plugin="missing-headers",
            title="Missing Content-Security-Policy",
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
            description="desc",
            rationale="why",
            target="https://example.test/",
            remediation="add header",
            proof={"type": "http"},
        )
        self.assertEqual(finding["id"], "")
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(finding["cvss"]["base_score"], 5.3)
        self.assertEqual(finding["cvss"]["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N")
        self.assertEqual(finding["details"], {})
        self.assertEqual(finding["references"], [])
        self.assertIsNone(finding["evidence"])
        self.assertTrue(finding["discovered_at"].endswith("Z"))

    def test_make_finding_keeps_explicit_collections(self) -> None:
        finding = make_finding(
            plugin="cors",
            title="Permissive CORS",
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
            description="desc",
            rationale="why",
            target="https://example.test/",
            remediation="restrict origins",
            proof={"type": "http"},
            details={"origin": "https://evil.test", "credentials": True},
            references=["https://example.test/advisory"],
        )
        self.assertEqual(finding["details"], {"origin": "https://evil.test", "credentials": True})
        self.assertEqual(finding["references"], ["https://example.test/advisory"])

    def test_make_finding_propagates_invalid_vector_error(self) -> None:
        with self.assertRaises(CVSSError):
            make_finding(
                plugin="cors",
                title="Permissive CORS",
                vector="CVSS:3.1/AV:N/AC:L",
                description="desc",
                rationale="why",
                target="https://example.test/",
                remediation="restrict origins",
                proof={"type": "http"},
            )

    def test_finding_log_row_flattens_cvss_and_evidence(self) -> None:
        finding = make_finding(
            plugin="banner",
            title="Exposed banner",
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            description="desc",
            rationale="why",
            target="https://example.test:8443/",
            remediation="hide it",
            proof={"type": "http"},
        )
        finding["id"] = "F-001"
        finding["evidence"] = {"path": "evidence/F-001.json", "reproduced": True}
        row = finding_log_row(finding)
        self.assertEqual(
            row,
            {
                "id": "F-001",
                "title": "Exposed banner",
                "plugin": "banner",
                "severity": "Medium",
                "cvss_score": 5.3,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "target": "https://example.test:8443/",
                "evidence_path": "evidence/F-001.json",
                "reproduced": True,
            },
        )
        # A finding without evidence or scoring data must not raise.
        minimal = {"id": "F-002", "title": "t", "plugin": "p", "severity": "Low", "target": "x"}
        bare = finding_log_row(minimal)
        self.assertIsNone(bare["cvss_score"])
        self.assertIsNone(bare["cvss_vector"])
        self.assertIsNone(bare["evidence_path"])
        self.assertIsNone(bare["reproduced"])
        # Explicit null sections (e.g. from older or external JSON) must also
        # be tolerated instead of raising AttributeError on .get().
        nulls = finding_log_row({"id": "F-003", "cvss": None, "evidence": None})
        self.assertIsNone(nulls["cvss_score"])
        self.assertIsNone(nulls["cvss_vector"])
        self.assertIsNone(nulls["evidence_path"])
        self.assertIsNone(nulls["reproduced"])


if __name__ == "__main__":
    unittest.main()
