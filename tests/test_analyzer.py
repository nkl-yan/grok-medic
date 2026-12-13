"""Tests for multi-language failure log parsing, JUnit XML, ANSI stripping, git blame, and AST scopes."""

from __future__ import annotations

import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from grok_medic.analyzer import FailureLogAnalyzer, sanitize_ci_log


class TestFailureLogAnalyzer(unittest.TestCase):
    def test_pytest_failure_with_local_ast_scope_and_git_blame(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            subprocess.run(["git", "init", "-b", "main"], cwd=tmpdir, capture_output=True, check=True)
            src_dir = Path(tmpdir) / "pkg"
            src_dir.mkdir()
            module_file = src_dir / "worker.py"
            module_file.write_text(
                textwrap.dedent(
                    """\
                    class BatchWorker:
                        def process_item(self, payload: dict) -> int:
                            count = payload["items_count"]
                            if count < 0:
                                raise ValueError("negative items_count not allowed")
                            return count * 2
                    """
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=tmpdir, capture_output=True, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test Maintainer",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-m",
                    "feat: add negative items_count guard",
                ],
                cwd=tmpdir,
                capture_output=True,
                check=True,
            )

            log = textwrap.dedent(
                f"""\
                ============================= test session starts ==============================
                collected 5 items
                Traceback (most recent call last):
                  File "{module_file}", line 5, in process_item
                    raise ValueError("negative items_count not allowed")
                ValueError: negative items_count not allowed
                FAILED tests/test_worker.py::test_negative_count - ValueError: negative items_count not allowed
                """
            )

            analyzer = FailureLogAnalyzer(workspace_root=tmpdir)
            result = analyzer.analyze(log)

            self.assertEqual(result.framework, "pytest")
            self.assertIn("tests/test_worker.py::test_negative_count", result.failed_tests)
            self.assertEqual(result.exception_type, "ValueError")
            self.assertEqual(len(result.frames), 1)
            frame = result.frames[0]
            self.assertEqual(frame.file_path, "pkg/worker.py")
            self.assertEqual(frame.enclosing_scope, "BatchWorker.process_item")
            self.assertIn(">>   5 |", frame.code_excerpt or "")
            self.assertIsNotNone(frame.last_commit)
            self.assertIn("negative items_count guard", frame.last_commit or "")
            self.assertLess(result.flakiness_score, 0.4)

    def test_ansi_and_github_actions_timestamp_stripping(self) -> None:
        noisy = (
            "2026-12-13T05:41:09.1029481Z \x1b[31m##[error]FAILED tests/test_api.py::test_ping - TimeoutError: timed out\x1b[0m\n"
            "2026-12-13T05:41:09.1031000Z   File \"src/api.py\", line 22, in ping\n"
        )
        cleaned = sanitize_ci_log(noisy)
        self.assertNotIn("\x1b[", cleaned)
        self.assertNotIn("2026-12-13T05:41:09", cleaned)

        res = FailureLogAnalyzer(enable_git_blame=False).analyze(noisy)
        self.assertEqual(res.framework, "pytest")
        self.assertEqual(res.frames[0].file_path, "src/api.py")
        self.assertGreaterEqual(res.flakiness_score, 0.4)

    def test_junit_xml_parsing_and_cluster_deduplication(self) -> None:
        xml_text = Path("examples/junit_report.xml").read_text(encoding="utf-8")
        res = FailureLogAnalyzer(enable_git_blame=False).analyze(xml_text)

        self.assertEqual(res.framework, "junit-xml")
        self.assertEqual(len(res.failed_tests), 2)
        self.assertEqual(res.exception_type, "ConnectionResetError")
        self.assertEqual(len(res.clusters), 1)
        self.assertEqual(res.clusters[0].count, 2)
        self.assertEqual(res.clusters[0].root_location, "src/ingestor/transport.py:138")
        self.assertGreater(res.estimated_raw_tokens, 0)

    def test_junit_xml_rejects_doctype_xxe(self) -> None:
        malicious_xml = """<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><testsuite></testsuite>"""
        with self.assertRaises(ValueError):
            FailureLogAnalyzer(enable_git_blame=False).analyze(malicious_xml)

    def test_typescript_structural_enclosing_scope_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ts_file = Path(tmpdir) / "retry.ts"
            ts_file.write_text(
                textwrap.dedent(
                    """\
                    export async function executeWithRetry(fn: () => Promise<void>) {
                      for (let i = 0; i < 3; i++) {
                        await fn();
                      }
                    }
                    """
                ),
                encoding="utf-8",
            )
            log = f"Error: boom\n    at execute ({ts_file}:3:5)\n"
            res = FailureLogAnalyzer(workspace_root=tmpdir, enable_git_blame=False).analyze(log)
            self.assertEqual(res.frames[0].enclosing_scope, "executeWithRetry")

    def test_vitest_flaky_retry_timeout_detection(self) -> None:
        sample = Path("examples/flaky_retry_vitest.log").read_text(encoding="utf-8")
        result = FailureLogAnalyzer(enable_git_blame=False).analyze(sample)

        self.assertIn(result.framework, {"vitest", "jest/vitest"})
        self.assertGreaterEqual(result.flakiness_score, 0.7)
        categories = {s.category for s in result.signals}
        self.assertIn("flaky_timing", categories)
        self.assertIn("retry_exhaustion", categories)

    def test_rust_stack_extraction(self) -> None:
        rust_log = textwrap.dedent(
            """\
            running 3 tests
            test engine::tests::test_channel_backpressure ... FAILED

            failures:
            ---- engine::tests::test_channel_backpressure stdout ----
            thread 'engine::tests::test_channel_backpressure' panicked at 'connection reset by peer':
              --> src/engine/channel.rs:142:9
            """
        )
        res = FailureLogAnalyzer(enable_git_blame=False).analyze(rust_log)
        self.assertEqual(res.framework, "cargo-test")
        self.assertEqual(res.failed_tests, ["engine::tests::test_channel_backpressure"])
        self.assertEqual(res.frames[0].file_path, "src/engine/channel.rs")
        self.assertEqual(res.frames[0].line_number, 142)


if __name__ == "__main__":
    unittest.main()
