"""Stdio JSON-RPC 2.0 MCP server for Grok Build."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO

from grok_medic import __version__
from grok_medic.analyzer import FailureLogAnalyzer
from grok_medic.diff_auditor import GitDiffAuditor
from grok_medic.sarif import RULE_CATALOG, diff_report_to_sarif
from grok_medic.xai_client import XAIClient


MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "parse_test_failure",
        "description": (
            "Parse raw CI/test failure output or JUnit XML (pytest, unittest, Vitest, Jest, Go, Rust), "
            "strip ANSI/GitHub Actions prefixes, extract AST/structural source excerpts + git blame commits, "
            "cluster shared failures, and compute flakiness & token-savings telemetry."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_log": {
                    "type": "string",
                    "description": "Raw terminal CI test output or JUnit XML report content.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional workspace directory path used to resolve source files and git blame.",
                },
            },
            "required": ["raw_log"],
        },
    },
    {
        "name": "audit_git_diff",
        "description": (
            "Audit a unified git diff (or live working tree diff) across 6 static & AST risk rules: "
            "SEC-001 secrets, FLAKY-002 unmocked sleeps/retries, COV-001 test gaps, API-003 signature breaks, "
            "ERR-004 swallowed exceptions, and ASYNC-005 blocking calls inside async coroutines."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff_text": {
                    "type": "string",
                    "description": "Optional raw unified diff string. If omitted, runs `git diff` in workspace_root.",
                },
                "staged": {
                    "type": "boolean",
                    "description": "Inspect staged changes (`git diff --cached`) when diff_text is omitted.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional git repository root directory.",
                },
            },
        },
    },
    {
        "name": "export_sarif_report",
        "description": (
            "Audit a git diff and return an OASIS SARIF 2.1.0 JSON report compatible with GitHub Code Scanning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff_text": {
                    "type": "string",
                    "description": "Optional raw unified diff string. If omitted, runs `git diff` in workspace_root.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional git repository root directory.",
                },
            },
        },
    },
    {
        "name": "diagnose_ci_failure",
        "description": (
            "Run full root-cause synthesis on a test failure log or JUnit XML (combining AST context, "
            "git blame, diff risk audit, and xAI Grok 4.7 reasoning when XAI_API_KEY is set)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_log": {
                    "type": "string",
                    "description": "Raw CI test failure log or JUnit XML.",
                },
                "diff_text": {
                    "type": "string",
                    "description": "Optional unified git diff to correlate recent code edits with the failure.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional workspace root directory.",
                },
                "reasoning_effort": {
                    "type": "string",
                    "enum": ["low", "medium", "high"],
                    "description": "Optional reasoning depth parameter for supported xAI reasoning models.",
                },
                "offline": {
                    "type": "boolean",
                    "description": "Force deterministic local heuristic synthesis without calling the network API.",
                },
            },
            "required": ["raw_log"],
        },
    },
    {
        "name": "generate_grok_build_task",
        "description": (
            "Generate a structured Plan Mode repair prompt, branch name, blame context, and verification gate "
            "ready for xAI's Grok Build coding agent."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_log": {
                    "type": "string",
                    "description": "Raw CI or test failure log to turn into an actionable Grok Build task.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional workspace root directory.",
                },
                "offline": {
                    "type": "boolean",
                    "description": "Use local heuristic diagnosis instead of calling xAI API.",
                },
            },
            "required": ["raw_log"],
        },
    },
]

MCP_PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "triage-ci-failure",
        "description": "Structured workflow for Grok Build to diagnose a CI failure log and craft a verified patch.",
        "arguments": [
            {
                "name": "log_path",
                "description": "Path to the failing CI log or JUnit XML file in the workspace.",
                "required": True,
            }
        ],
    },
    {
        "name": "pre-pr-risk-gate",
        "description": "Pre-PR security, signature compatibility, and async-safety audit gate for Grok Build.",
        "arguments": [],
    },
]

MCP_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "grok-medic://rules/catalog",
        "name": "Grok Medic Static & AST Risk Rule Catalog",
        "description": "Machine-readable catalog of SEC-001, FLAKY-002, COV-001, API-003, ERR-004, and ASYNC-005 rules.",
        "mimeType": "application/json",
    },
    {
        "uri": "grok-medic://workspace/git-summary",
        "name": "Workspace Git Status Summary",
        "description": "Read-only branch, HEAD commit, and working tree modification count.",
        "mimeType": "application/json",
    },
]


class GrokMedicMCPServer:
    """Read-only JSON-RPC 2.0 MCP server over stdio for Grok Build and MCP hosts."""

    def __init__(self, workspace_root: Optional[str] = None) -> None:
        self.default_workspace = workspace_root

    def handle_request(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = message.get("method", "")
        msg_id = message.get("id")
        params = message.get("params") or {}

        if msg_id is None:
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "prompts": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": "grok-medic", "version": __version__},
                }
                return self._ok(msg_id, result)

            if method == "ping":
                return self._ok(msg_id, {})

            if method == "tools/list":
                return self._ok(msg_id, {"tools": MCP_TOOLS})

            if method == "tools/call":
                tool_name = params.get("name", "")
                arguments = params.get("arguments") or {}
                payload = self._dispatch_tool(tool_name, arguments)
                return self._ok(
                    msg_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, indent=2),
                            }
                        ],
                        "isError": False,
                    },
                )

            if method == "prompts/list":
                return self._ok(msg_id, {"prompts": MCP_PROMPTS})

            if method == "prompts/get":
                prompt_name = params.get("name", "")
                prompt_args = params.get("arguments") or {}
                return self._ok(msg_id, self._get_prompt(prompt_name, prompt_args))

            if method == "resources/list":
                return self._ok(msg_id, {"resources": MCP_RESOURCES})

            if method == "resources/read":
                uri = str(params.get("uri", ""))
                return self._ok(msg_id, self._read_resource(uri))

            return self._err(msg_id, -32601, f"Method not found: {method}")
        except Exception as exc:  # noqa: BLE001
            return self._ok(
                msg_id,
                {
                    "content": [{"type": "text", "text": f"Tool execution error: {exc}"}],
                    "isError": True,
                },
            )

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        ws = args.get("workspace_root") or self.default_workspace

        if name == "parse_test_failure":
            raw_log = str(args.get("raw_log", ""))
            analysis = FailureLogAnalyzer(workspace_root=ws).analyze(raw_log)
            return analysis.to_dict()

        if name == "audit_git_diff":
            auditor = GitDiffAuditor(workspace_root=ws)
            diff_text = args.get("diff_text")
            if diff_text is None:
                diff_text = auditor.collect_git_diff(staged=bool(args.get("staged", False)))
            report = auditor.audit_diff(str(diff_text))
            return report.to_dict()

        if name == "export_sarif_report":
            auditor = GitDiffAuditor(workspace_root=ws)
            diff_text = args.get("diff_text")
            if diff_text is None:
                diff_text = auditor.collect_git_diff()
            report = auditor.audit_diff(str(diff_text))
            return diff_report_to_sarif(report, version=__version__)

        if name == "diagnose_ci_failure":
            raw_log = str(args.get("raw_log", ""))
            analyzer = FailureLogAnalyzer(workspace_root=ws)
            analysis = analyzer.analyze(raw_log)

            diff_report = None
            if args.get("diff_text"):
                diff_report = GitDiffAuditor(workspace_root=ws).audit_diff(str(args["diff_text"]))

            client = XAIClient(reasoning_effort=args.get("reasoning_effort"))
            diagnosis = client.diagnose(
                analysis,
                diff_report=diff_report,
                force_offline=bool(args.get("offline", False)),
            )
            return {
                "analysis": analysis.to_dict(),
                "diagnosis": diagnosis.to_dict(),
            }

        if name == "generate_grok_build_task":
            raw_log = str(args.get("raw_log", ""))
            analysis = FailureLogAnalyzer(workspace_root=ws).analyze(raw_log)
            client = XAIClient()
            diagnosis = client.diagnose(
                analysis,
                force_offline=bool(args.get("offline", False)),
            )
            task = client.generate_grok_build_task(analysis, diagnosis)
            return task.to_dict()

        raise ValueError(f"Unknown MCP tool: {name}")

    @staticmethod
    def _get_prompt(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if name == "triage-ci-failure":
            log_path = arguments.get("log_path", "ci-failure.log")
            return {
                "description": f"Diagnose and repair CI failure from {log_path}",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": (
                                f"Read `{log_path}` and invoke the `grok-medic` MCP tool `diagnose_ci_failure` "
                                "alongside `audit_git_diff`. Present a Plan Mode repair strategy addressing the "
                                "root cause without breaking public function signatures, then run tests to verify."
                            ),
                        },
                    }
                ],
            }
        if name == "pre-pr-risk-gate":
            return {
                "description": "Audit working git diff before opening a pull request",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": (
                                "Call `audit_git_diff` from `grok-medic` on the current repository changes. "
                                "If risk_score > 0, fix every SEC-001, API-003, ASYNC-005, ERR-004, or FLAKY-002 "
                                "finding and re-audit until clean before committing."
                            ),
                        },
                    }
                ],
            }
        raise ValueError(f"Unknown MCP prompt: {name}")

    def _read_resource(self, uri: str) -> Dict[str, Any]:
        if uri == "grok-medic://rules/catalog":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(RULE_CATALOG, indent=2),
                    }
                ]
            }
        if uri == "grok-medic://workspace/git-summary":
            ws = Path(self.default_workspace or os.getcwd()).resolve()
            summary = self._collect_git_summary(ws)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(summary, indent=2),
                    }
                ]
            }
        raise ValueError(f"Unknown MCP resource URI: {uri}")

    @staticmethod
    def _collect_git_summary(workspace: Path) -> Dict[str, Any]:
        def _git(*git_args: str) -> str:
            res = subprocess.run(
                ["git", *git_args],
                cwd=str(workspace),
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            return res.stdout.strip() if res.returncode == 0 else ""

        branch = _git("rev-parse", "--abbrev-ref", "HEAD") or "detached"
        head = _git("log", "-n", "1", "--pretty=format:%h %s")
        status_lines = [ln for ln in _git("status", "--porcelain").splitlines() if ln.strip()]
        return {
            "workspace": str(workspace),
            "branch": branch,
            "head": head,
            "modified_entries": len(status_lines),
        }

    def serve_stdio(
        self,
        stdin: TextIO = sys.stdin,
        stdout: TextIO = sys.stdout,
    ) -> None:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = self._err(None, -32700, f"Parse error: {exc}")
                stdout.write(json.dumps(err_resp) + "\n")
                stdout.flush()
                continue

            response = self.handle_request(msg)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()

    @staticmethod
    def _ok(msg_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _err(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": code, "message": message},
        }
