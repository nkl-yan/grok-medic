"""Tests for xAI Grok API client, Grok Build task generation, CLI gates, and full MCP JSON-RPC 2.0 server."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from grok_medic.analyzer import FailureLogAnalyzer
from grok_medic.cli import main as cli_main
from grok_medic.mcp_server import GrokMedicMCPServer
from grok_medic.xai_client import XAIClient


class TestXAIClientAndMCP(unittest.TestCase):
    def test_offline_diagnosis_and_grok_build_task(self) -> None:
        raw_log = Path("examples/flaky_retry_vitest.log").read_text(encoding="utf-8")
        analysis = FailureLogAnalyzer(enable_git_blame=False).analyze(raw_log)
        client = XAIClient(api_key="")

        diag = client.diagnose(analysis, force_offline=True)
        self.assertEqual(diag.mode, "offline_heuristic")
        self.assertTrue(diag.is_flaky)
        self.assertIn("src/retry.ts", diag.affected_files)

        task = client.generate_grok_build_task(analysis, diag)
        self.assertTrue(task.branch_suggestion.startswith("fix/flaky-"))
        self.assertIn("src/retry.ts", task.target_files)
        self.assertIn("Grok Build", task.to_markdown())

    def test_xai_api_diagnosis_with_mocked_completion_and_diff(self) -> None:
        raw_log = Path("examples/python_pool_timeout.log").read_text(encoding="utf-8")
        analysis = FailureLogAnalyzer(enable_git_blame=False).analyze(raw_log)
        client = XAIClient(api_key="test-key", model="grok-4.7", reasoning_effort="high")

        mock_api_payload = {
            "id": "chatcmpl-grok-47",
            "model": "grok-4.7",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "root_cause": "`dispatch_batch` acquires a second nested connection from a pool of size 2 without releasing the outer connection, causing deterministic self-deadlock.",
                                "confidence": 0.95,
                                "is_flaky": False,
                                "affected_files": ["src/dispatcher.py", "tests/test_dispatcher.py"],
                                "fix_steps": [
                                    "Reuse the already-acquired connection `conn` across iterations.",
                                    "Add a regression test with `max_size=1`.",
                                ],
                                "verification_commands": [
                                    "pytest tests/test_dispatcher.py::test_dispatch_batch_releases_connection -q"
                                ],
                                "suggested_patch_notes": "Wrap `pool.acquire()` in an async context manager.",
                                "suggested_diff": "--- a/src/dispatcher.py\n+++ b/src/dispatcher.py\n@@ -65,3 +65,2 @@\n-        nested = await pool.acquire()",
                            }
                        ),
                    },
                }
            ],
            "usage": {"prompt_tokens": 412, "completion_tokens": 180, "total_tokens": 592},
        }

        with patch.object(XAIClient, "_post_chat_completion", return_value=mock_api_payload):
            diag = client.diagnose(analysis)

        self.assertEqual(diag.mode, "xai_api")
        self.assertEqual(diag.model, "grok-4.7")
        self.assertAlmostEqual(diag.confidence, 0.95)
        self.assertFalse(diag.is_flaky)
        self.assertEqual(diag.token_usage["total_tokens"], 592)
        self.assertIn("```diff", diag.to_markdown())

    def test_mcp_stdio_tools_prompts_and_resources_lifecycle(self) -> None:
        server = GrokMedicMCPServer()
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "prompts/get",
                "params": {"name": "triage-ci-failure", "arguments": {"log_path": "examples/junit_report.xml"}},
            },
            {"jsonrpc": "2.0", "id": 5, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": "grok-medic://rules/catalog"},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "generate_grok_build_task",
                    "arguments": {
                        "raw_log": Path("examples/junit_report.xml").read_text(encoding="utf-8"),
                        "offline": True,
                    },
                },
            },
        ]
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()

        server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
        responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]

        self.assertEqual(len(responses), 7)
        caps = responses[0]["result"]["capabilities"]
        self.assertIn("tools", caps)
        self.assertIn("prompts", caps)
        self.assertIn("resources", caps)

        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertIn("export_sarif_report", tool_names)

        prompt_names = [p["name"] for p in responses[2]["result"]["prompts"]]
        self.assertIn("triage-ci-failure", prompt_names)
        self.assertIn("examples/junit_report.xml", responses[3]["result"]["messages"][0]["content"]["text"])

        resource_uris = [r["uri"] for r in responses[4]["result"]["resources"]]
        self.assertIn("grok-medic://rules/catalog", resource_uris)
        catalog_json = json.loads(responses[5]["result"]["contents"][0]["text"])
        self.assertIn("ASYNC-005", catalog_json)

        tool_output = json.loads(responses[6]["result"]["content"][0]["text"])
        self.assertIn("prompt", tool_output)

    def test_cli_sarif_rules_and_fail_on_threshold(self) -> None:
        out = io.StringIO()
        with patch("sys.stdout", out):
            rc = cli_main(
                ["audit", "--patch", "examples/risky_pr.patch", "--format", "sarif", "--fail-on", "high"]
            )
        self.assertEqual(rc, 2)
        sarif = json.loads(out.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")

        rules_out = io.StringIO()
        with patch("sys.stdout", rules_out):
            rc_rules = cli_main(["rules", "--format", "json"])
        self.assertEqual(rc_rules, 0)
        self.assertIn("ERR-004", json.loads(rules_out.getvalue()))


if __name__ == "__main__":
    unittest.main()
