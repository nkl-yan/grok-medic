"""Tests for unified git diff parsing, 6 static/AST risk rules, SARIF 2.1.0, and GitHub annotations."""

from __future__ import annotations

import unittest
from pathlib import Path

from grok_medic.diff_auditor import GitDiffAuditor


class TestGitDiffAuditor(unittest.TestCase):
    def test_risky_patch_triggers_critical_and_high_findings(self) -> None:
        patch_text = Path("examples/risky_pr.patch").read_text(encoding="utf-8")
        report = GitDiffAuditor().audit_diff(patch_text)

        self.assertEqual(report.files_changed, ["src/retry_client.py"])
        self.assertEqual(report.risk_level, "critical")
        self.assertGreaterEqual(report.risk_score, 75)

        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("SEC-001", rule_ids)
        self.assertIn("FLAKY-002", rule_ids)
        self.assertIn("COV-001", rule_ids)
        self.assertIn("API-003", rule_ids)

    def test_dynamic_xai_prefix_secret_detection(self) -> None:
        synthetic_token = "xai-" + ("A9b8" * 7)
        diff = (
            "diff --git a/app/config.py b/app/config.py\n"
            "--- a/app/config.py\n"
            "+++ b/app/config.py\n"
            "@@ -1,2 +1,3 @@\n"
            f"+TOKEN = '{synthetic_token}'\n"
        )
        report = GitDiffAuditor().audit_diff(diff)
        self.assertEqual(report.risk_level, "critical")
        self.assertTrue(any(f.rule_id == "SEC-001" for f in report.findings))

    def test_async_blocking_and_swallowed_exception_and_added_required_param(self) -> None:
        diff = (
            "diff --git a/src/service.py b/src/service.py\n"
            "--- a/src/service.py\n"
            "+++ b/src/service.py\n"
            "@@ -10,4 +10,9 @@\n"
            "-async def fetch_profile(user_id: str) -> dict:\n"
            "+async def fetch_profile(user_id: str, region: str) -> dict:\n"
            "+    try:\n"
            "+        time.sleep(0.5)\n"
            "+    except Exception:\n"
            "+        pass\n"
            "+    return {}\n"
            "diff --git a/tests/test_service.py b/tests/test_service.py\n"
            "--- a/tests/test_service.py\n"
            "+++ b/tests/test_service.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+# test placeholder\n"
        )
        report = GitDiffAuditor().audit_diff(diff)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("API-003", rule_ids)
        self.assertIn("ASYNC-005", rule_ids)
        self.assertIn("ERR-004", rule_ids)

    def test_sarif_and_github_annotations_export(self) -> None:
        patch_text = Path("examples/risky_pr.patch").read_text(encoding="utf-8")
        report = GitDiffAuditor().audit_diff(patch_text)

        sarif = report.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "grok-medic")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 4)

        annotations = report.to_github_annotations()
        self.assertIn("::error file=src/retry_client.py", annotations)
        self.assertIn("[SEC-001]", annotations)

    def test_clean_small_diff_with_tests_has_low_risk(self) -> None:
        clean_diff = (
            "diff --git a/src/math_utils.py b/src/math_utils.py\n"
            "--- a/src/math_utils.py\n"
            "+++ b/src/math_utils.py\n"
            "@@ -1,3 +1,3 @@\n"
            "-def clamp(val: int, high: int = 10) -> int:\n"
            "+def clamp(val: int, high: int = 10, low: int = 0) -> int:\n"
            "diff --git a/tests/test_math_utils.py b/tests/test_math_utils.py\n"
            "--- a/tests/test_math_utils.py\n"
            "+++ b/tests/test_math_utils.py\n"
            "@@ -1,2 +1,4 @@\n"
            "+def test_clamp_low():\n"
            "+    assert clamp(-3, high=10, low=0) == 0\n"
        )
        report = GitDiffAuditor().audit_diff(clean_diff)
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.risk_level, "low")
        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
