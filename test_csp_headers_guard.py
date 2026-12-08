import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import csp_headers_guard  # noqa: E402


class TestCspHeadersGuard(unittest.TestCase):
    def test_hardened_headers_score_100(self) -> None:
        raw = (ROOT / "samples" / "hardened_headers.txt").read_text(encoding="utf-8")
        report = csp_headers_guard.audit_headers(raw)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "HARDENED")
        self.assertEqual(report["findingCount"], 0)

    def test_vulnerable_headers_catch_all_8_rules(self) -> None:
        raw = (ROOT / "samples" / "vulnerable_headers.txt").read_text(encoding="utf-8")
        report = csp_headers_guard.audit_headers(raw)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"HDR-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "VULNERABLE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
