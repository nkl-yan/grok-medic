"""Command-line interface for grok-medic."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from grok_medic import __version__
from grok_medic.analyzer import FailureLogAnalyzer
from grok_medic.diff_auditor import GitDiffAuditor
from grok_medic.mcp_server import GrokMedicMCPServer
from grok_medic.sarif import RULE_CATALOG
from grok_medic.xai_client import DEFAULT_XAI_MODEL, XAIClient


_RISK_ORDER = {
    "low": 1,
    "moderate": 2,
    "high": 3,
    "critical": 4,
}


def _read_input_text(file_arg: Optional[str]) -> str:
    if file_arg and file_arg != "-":
        return Path(file_arg).read_text(encoding="utf-8", errors="replace")
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise SystemExit("Error: provide a log/JUnit XML file path or pipe CI output via stdin.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grok-medic",
        description="CI test failure analyzer, git diff risk linter, and MCP server for xAI Grok and Grok Build.",
    )
    parser.add_argument("--version", action="version", version=f"grok-medic {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # diagnose
    p_diag = sub.add_parser("diagnose", help="Diagnose a CI/test failure log or JUnit XML with AST context and xAI Grok.")
    p_diag.add_argument("logfile", nargs="?", help="Path to test failure log / JUnit XML (or '-' for stdin).")
    p_diag.add_argument("--workspace", default=None, help="Workspace root directory for resolving source files.")
    p_diag.add_argument("--with-diff", action="store_true", help="Correlate failure with live `git diff` findings.")
    p_diag.add_argument("--no-blame", action="store_true", help="Skip `git log -L` line blame correlation.")
    p_diag.add_argument("--model", default=DEFAULT_XAI_MODEL, help=f"xAI model ID (default: {DEFAULT_XAI_MODEL}).")
    p_diag.add_argument(
        "--reasoning-effort",
        choices=["low", "medium", "high"],
        default=None,
        help="Optional reasoning depth for supported xAI reasoning models.",
    )
    p_diag.add_argument("--offline", action="store_true", help="Run deterministic local heuristic synthesis only.")
    p_diag.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format.")

    # audit
    p_audit = sub.add_parser("audit", help="Audit a git diff or patch file for regressions, secrets, async stalls, and signature breaks.")
    p_audit.add_argument("--patch", default=None, help="Path to unified `.patch` / `.diff` file (defaults to `git diff`).")
    p_audit.add_argument("--staged", action="store_true", help="Audit staged changes (`git diff --cached`).")
    p_audit.add_argument("--base", default=None, help="Git base ref to diff against (e.g. `origin/main`).")
    p_audit.add_argument("--workspace", default=None, help="Git workspace root directory.")
    p_audit.add_argument(
        "--format",
        choices=["markdown", "json", "sarif", "github"],
        default="markdown",
        help="Output format (`sarif` for GitHub Code Scanning, `github` for inline PR annotations).",
    )
    p_audit.add_argument(
        "--fail-on",
        choices=["none", "moderate", "high", "critical"],
        default="none",
        help="Exit with code 2 if computed risk level meets or exceeds this threshold.",
    )

    # task
    p_task = sub.add_parser("task", help="Generate a Plan Mode repair prompt for xAI's Grok Build coding agent.")
    p_task.add_argument("logfile", nargs="?", help="Path to test failure log / JUnit XML (or '-' for stdin).")
    p_task.add_argument("--workspace", default=None, help="Workspace root directory.")
    p_task.add_argument("--no-blame", action="store_true", help="Skip `git log -L` line blame correlation.")
    p_task.add_argument("--model", default=DEFAULT_XAI_MODEL, help=f"xAI model ID (default: {DEFAULT_XAI_MODEL}).")
    p_task.add_argument("--offline", action="store_true", help="Run deterministic local heuristic synthesis only.")
    p_task.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format.")

    # rules
    p_rules = sub.add_parser("rules", help="List all built-in static & AST diff audit rules.")
    p_rules.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format.")

    # mcp
    p_mcp = sub.add_parser("mcp", help="Run the stdio JSON-RPC 2.0 MCP server for Grok Build and AI editors.")
    p_mcp.add_argument("--workspace", default=None, help="Default workspace root directory.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "diagnose":
        raw_log = _read_input_text(args.logfile)
        analyzer = FailureLogAnalyzer(
            workspace_root=args.workspace,
            enable_git_blame=not args.no_blame,
        )
        analysis = analyzer.analyze(raw_log)

        diff_report = None
        if args.with_diff:
            auditor = GitDiffAuditor(workspace_root=args.workspace)
            diff_report = auditor.audit_diff(auditor.collect_git_diff())

        client = XAIClient(model=args.model, reasoning_effort=args.reasoning_effort)
        diagnosis = client.diagnose(analysis, diff_report=diff_report, force_offline=args.offline)

        if args.format == "json":
            print(
                json.dumps(
                    {
                        "analysis": analysis.to_dict(),
                        "diagnosis": diagnosis.to_dict(),
                        "diff_audit": diff_report.to_dict() if diff_report else None,
                    },
                    indent=2,
                )
            )
        else:
            print(diagnosis.to_markdown())
        return 0

    if args.command == "audit":
        auditor = GitDiffAuditor(workspace_root=args.workspace)
        if args.patch:
            diff_text = Path(args.patch).read_text(encoding="utf-8", errors="replace")
        else:
            diff_text = auditor.collect_git_diff(staged=args.staged, base_ref=args.base)
        report = auditor.audit_diff(diff_text)

        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        elif args.format == "sarif":
            print(json.dumps(report.to_sarif(), indent=2))
        elif args.format == "github":
            print(report.to_github_annotations())
        else:
            print(report.to_markdown())

        if args.fail_on != "none":
            if _RISK_ORDER.get(report.risk_level, 0) >= _RISK_ORDER[args.fail_on]:
                return 2
        return 0

    if args.command == "task":
        raw_log = _read_input_text(args.logfile)
        analysis = FailureLogAnalyzer(
            workspace_root=args.workspace,
            enable_git_blame=not args.no_blame,
        ).analyze(raw_log)
        client = XAIClient(model=args.model)
        diagnosis = client.diagnose(analysis, force_offline=args.offline)
        task = client.generate_grok_build_task(analysis, diagnosis)
        if args.format == "json":
            print(json.dumps(task.to_dict(), indent=2))
        else:
            print(task.to_markdown())
        return 0

    if args.command == "rules":
        if args.format == "json":
            print(json.dumps(RULE_CATALOG, indent=2))
        else:
            lines = ["## Static & AST Diff Rules", ""]
            for rule_id, meta in RULE_CATALOG.items():
                lines.append(
                    f"- **`{rule_id}` ({meta['name']})** (severity `{meta['securitySeverity']}`): {meta['shortDescription']}"
                )
            print("\n".join(lines))
        return 0

    if args.command == "mcp":
        server = GrokMedicMCPServer(workspace_root=args.workspace)
        server.serve_stdio()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
