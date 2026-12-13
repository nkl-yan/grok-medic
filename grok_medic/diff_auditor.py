"""Unified git diff parser and static/AST risk checks."""

from __future__ import annotations

import ast
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from grok_medic.models import DiffAuditReport, DiffHunk, DiffRiskFinding


_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(?:\s*(.*))?$")

_SECRET_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"xai-[A-Za-z0-9]{24,}"), "Hardcoded xAI API key (`xai-...`)"),
    (re.compile(r"sk-[A-Za-z0-9]{24,}"), "Hardcoded API secret key (`sk-...`)"),
    (re.compile(r"ghp_[A-Za-z0-9]{28,}"), "Hardcoded GitHub Personal Access Token (`ghp_...`)"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "Hardcoded AWS Access Key ID (`AKIA...`)"),
    (
        re.compile(r"(?i)\b(api_key|secret_key|access_token)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
        "Hardcoded credential literal assignment",
    ),
]

_CONCURRENCY_RETRY_CALL_RE = re.compile(
    r"\b(time\.sleep|asyncio\.sleep|asyncio\.gather|ThreadPoolExecutor|setTimeout|setInterval|Promise\.race)\s*\("
    r"|@(?:[\w.]+\.)?retry\b"
)

_EMPTY_CATCH_JS_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
_BARE_EXCEPT_PY_RE = re.compile(r"^(\s*)except(?:\s+[A-Za-z0-9_., ()]+)?\s*:\s*(?:#.*)?$")
_PASS_OR_ELLIPSIS_RE = re.compile(r"^\s*(?:pass|\.\.\.)\s*(?:#.*)?$")

_ASYNC_DEF_RE = re.compile(r"^(\s*)async\s+def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_SYNC_DEF_RE = re.compile(r"^(\s*)def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_BLOCKING_IN_ASYNC_RE = re.compile(
    r"\b(time\.sleep|requests\.(?:get|post|put|delete|patch|request)|urllib\.request\.urlopen|subprocess\.run)\s*\("
)

_SEVERITY_WEIGHTS = {
    "critical": 45,
    "high": 25,
    "medium": 12,
    "low": 5,
}


@dataclass
class _ParsedHunkMeta:
    hunk: DiffHunk
    header_context: str = ""
    raw_lines: List[str] = field(default_factory=list)


class GitDiffAuditor:
    """Audits git working-tree diffs or patch files for regression risks, signature breaks, async stalls, and test gaps."""

    def __init__(self, workspace_root: Optional[str] = None) -> None:
        self.workspace_root = Path(workspace_root or os.getcwd()).resolve()

    def collect_git_diff(self, staged: bool = False, base_ref: Optional[str] = None) -> str:
        cmd = ["git", "diff"]
        if staged:
            cmd.append("--cached")
        elif base_ref:
            cmd.append(base_ref)
        result = subprocess.run(
            cmd,
            cwd=str(self.workspace_root),
            capture_output=True,
            text=True,
            check=False,
        )
        return result.stdout

    def audit_diff(self, diff_text: str) -> DiffAuditReport:
        parsed_metas, files_changed, total_add, total_del = self._parse_unified_diff(diff_text)
        hunks = [m.hunk for m in parsed_metas]
        findings: List[DiffRiskFinding] = []

        findings.extend(self._check_secrets(hunks))
        findings.extend(self._check_retry_and_timing_mutations(hunks, files_changed))
        findings.extend(self._check_missing_test_updates(files_changed, total_add))
        findings.extend(self._check_signature_breaks(hunks))
        findings.extend(self._check_swallowed_exceptions(hunks))
        findings.extend(self._check_blocking_calls_in_async(parsed_metas))

        score = min(100, sum(_SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings))
        if any(f.severity == "critical" for f in findings):
            level = "critical"
        elif score >= 45:
            level = "high"
        elif score >= 20:
            level = "moderate"
        else:
            level = "low"

        return DiffAuditReport(
            files_changed=files_changed,
            total_additions=total_add,
            total_deletions=total_del,
            risk_score=score,
            risk_level=level,
            findings=findings,
            hunks=hunks,
        )

    def _parse_unified_diff(
        self, diff_text: str
    ) -> Tuple[List[_ParsedHunkMeta], List[str], int, int]:
        metas: List[_ParsedHunkMeta] = []
        files: List[str] = []
        seen_files = set()
        current_file: Optional[str] = None
        current_meta: Optional[_ParsedHunkMeta] = None
        total_add = 0
        total_del = 0

        for line in diff_text.splitlines():
            file_match = _DIFF_FILE_RE.match(line)
            if file_match:
                current_file = file_match.group(1).strip()
                if current_file != "/dev/null" and current_file not in seen_files:
                    seen_files.add(current_file)
                    files.append(current_file)
                current_meta = None
                continue

            hunk_match = _HUNK_HEADER_RE.match(line)
            if hunk_match and current_file:
                hunk = DiffHunk(
                    file_path=current_file,
                    old_start=int(hunk_match.group(1)),
                    old_count=int(hunk_match.group(2) or "1"),
                    new_start=int(hunk_match.group(3)),
                    new_count=int(hunk_match.group(4) or "1"),
                )
                current_meta = _ParsedHunkMeta(
                    hunk=hunk,
                    header_context=(hunk_match.group(5) or "").strip(),
                )
                metas.append(current_meta)
                continue

            if current_meta is not None:
                current_meta.raw_lines.append(line)
                if line.startswith("+") and not line.startswith("+++"):
                    current_meta.hunk.added_lines.append(line[1:])
                    total_add += 1
                elif line.startswith("-") and not line.startswith("---"):
                    current_meta.hunk.removed_lines.append(line[1:])
                    total_del += 1

        return metas, files, total_add, total_del

    @staticmethod
    def _is_ignored_or_comment(line: str) -> bool:
        stripped = line.strip()
        if not stripped:
            return True
        if stripped.startswith(("#", "//", "/*", "*")):
            return True
        if "nosec" in stripped or "allowlist secret" in stripped or "noqa" in stripped:
            return True
        if "re.compile(" in stripped:
            return True
        return False

    def _check_secrets(self, hunks: List[DiffHunk]) -> List[DiffRiskFinding]:
        findings: List[DiffRiskFinding] = []
        for hunk in hunks:
            for offset, added in enumerate(hunk.added_lines):
                if self._is_ignored_or_comment(added):
                    continue
                for pattern, label in _SECRET_PATTERNS:
                    if pattern.search(added):
                        findings.append(
                            DiffRiskFinding(
                                rule_id="SEC-001",
                                severity="critical",
                                file_path=hunk.file_path,
                                line_hint=hunk.new_start + offset,
                                title="Potential Hardcoded API Key or Secret",
                                detail=f"{label} detected in added diff lines.",
                                recommendation="Load secrets from environment variables (e.g. `os.environ.get('XAI_API_KEY')`) and rotate exposed keys immediately.",
                            )
                        )
                        break
        return findings

    def _check_retry_and_timing_mutations(
        self, hunks: List[DiffHunk], files_changed: List[str]
    ) -> List[DiffRiskFinding]:
        findings: List[DiffRiskFinding] = []
        has_test_file = any(self._is_test_path(f) for f in files_changed)
        reported_files = set()

        for hunk in hunks:
            if self._is_test_path(hunk.file_path) or hunk.file_path in reported_files:
                continue
            if not hunk.file_path.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs")):
                continue
            for offset, added in enumerate(hunk.added_lines):
                if self._is_ignored_or_comment(added):
                    continue
                m = _CONCURRENCY_RETRY_CALL_RE.search(added)
                if m and not has_test_file:
                    primitive = (m.group(1) or m.group(0)).strip()
                    reported_files.add(hunk.file_path)
                    findings.append(
                        DiffRiskFinding(
                            rule_id="FLAKY-002",
                            severity="high",
                            file_path=hunk.file_path,
                            line_hint=hunk.new_start + offset,
                            title="Retry, Sleep, or Concurrency Primitive Modified Without Tests",
                            detail=f"Modified `{primitive}` behavior in `{hunk.file_path}` without accompanying test updates.",
                            recommendation="Inject deterministic clock/backoff hooks in tests to prevent flaky CI timeouts under load.",
                        )
                    )
                    break
        return findings

    def _check_missing_test_updates(
        self, files_changed: List[str], total_add: int
    ) -> List[DiffRiskFinding]:
        code_extensions = (".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs")
        prod_files = [
            f for f in files_changed if f.endswith(code_extensions) and not self._is_test_path(f)
        ]
        test_files = [f for f in files_changed if self._is_test_path(f)]

        if prod_files and not test_files and total_add >= 12:
            return [
                DiffRiskFinding(
                    rule_id="COV-001",
                    severity="medium",
                    file_path=prod_files[0],
                    line_hint=None,
                    title="Production Logic Modified Without Corresponding Test Changes",
                    detail=f"{len(prod_files)} production module(s) changed (+{total_add} lines) with zero test files touched.",
                    recommendation="Add or update regression unit tests covering the modified branches before merging.",
                )
            ]
        return []

    def _check_signature_breaks(self, hunks: List[DiffHunk]) -> List[DiffRiskFinding]:
        """Detects breaking function parameter removals or new required positional parameters."""
        findings: List[DiffRiskFinding] = []
        py_sig_re = re.compile(r"^\s*(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)")
        ts_sig_re = re.compile(r"^\s*export\s+(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(([^)]*)\)")

        for hunk in hunks:
            if self._is_test_path(hunk.file_path):
                continue
            is_py = hunk.file_path.endswith(".py")
            is_ts = hunk.file_path.endswith((".ts", ".tsx", ".js", ".jsx"))
            if not (is_py or is_ts):
                continue

            sig_re = py_sig_re if is_py else ts_sig_re
            old_sigs: Dict[str, Tuple[List[str], List[str]]] = {}
            new_sigs: Dict[str, Tuple[List[str], List[str]]] = {}

            for line in hunk.removed_lines:
                m = sig_re.match(line)
                if m and not m.group(1).startswith("_"):
                    old_sigs[m.group(1)] = self._parse_params_with_required(m.group(2), is_py=is_py)

            for line in hunk.added_lines:
                m = sig_re.match(line)
                if m and not m.group(1).startswith("_"):
                    new_sigs[m.group(1)] = self._parse_params_with_required(m.group(2), is_py=is_py)

            for func_name, (old_all, old_req) in old_sigs.items():
                if func_name not in new_sigs:
                    continue
                new_all, new_req = new_sigs[func_name]
                removed_params = [p for p in old_all if p not in new_all and p not in {"self", "cls"}]
                added_required = [p for p in new_req if p not in old_all and p not in {"self", "cls"}]

                if removed_params or added_required:
                    reasons: List[str] = []
                    if removed_params:
                        reasons.append(f"removed parameter(s) {removed_params}")
                    if added_required:
                        reasons.append(f"added required positional parameter(s) {added_required} without default")
                    findings.append(
                        DiffRiskFinding(
                            rule_id="API-003",
                            severity="high",
                            file_path=hunk.file_path,
                            line_hint=hunk.new_start,
                            title=f"Breaking Public Signature Change in `{func_name}()`",
                            detail=f"Public function `{func_name}` {'; '.join(reasons)}.",
                            recommendation="Preserve backward compatibility via optional parameters with default values or update all downstream callers.",
                        )
                    )
        return findings

    def _check_swallowed_exceptions(self, hunks: List[DiffHunk]) -> List[DiffRiskFinding]:
        """Detects silent `except: pass` in Python or empty `catch {}` blocks in TypeScript/JavaScript."""
        findings: List[DiffRiskFinding] = []
        for hunk in hunks:
            if self._is_test_path(hunk.file_path):
                continue

            if hunk.file_path.endswith(".py"):
                added = hunk.added_lines
                for idx in range(len(added) - 1):
                    if _BARE_EXCEPT_PY_RE.match(added[idx]) and _PASS_OR_ELLIPSIS_RE.match(added[idx + 1]):
                        if "nosec" in added[idx] or "noqa" in added[idx]:
                            continue
                        findings.append(
                            DiffRiskFinding(
                                rule_id="ERR-004",
                                severity="medium",
                                file_path=hunk.file_path,
                                line_hint=hunk.new_start + idx,
                                title="Silent Exception Swallowing (`except: pass`)",
                                detail="Exception block silently discards runtime errors without logging, re-raising, or fallback telemetry.",
                                recommendation="Catch narrow exception types (e.g. `OSError`, `ValueError`) and log or surface context explicitly.",
                            )
                        )
            elif hunk.file_path.endswith((".ts", ".tsx", ".js", ".jsx")):
                for idx, line in enumerate(hunk.added_lines):
                    if _EMPTY_CATCH_JS_RE.search(line):
                        findings.append(
                            DiffRiskFinding(
                                rule_id="ERR-004",
                                severity="medium",
                                file_path=hunk.file_path,
                                line_hint=hunk.new_start + idx,
                                title="Empty `catch {}` Block Swallows Rejection",
                                detail="Empty `catch {}` block suppresses runtime errors and masks flaky failures.",
                                recommendation="Record structured error telemetry or rethrow unexpected exceptions.",
                            )
                        )
        return findings

    def _check_blocking_calls_in_async(self, metas: List[_ParsedHunkMeta]) -> List[DiffRiskFinding]:
        """Detects synchronous blocking sleep/HTTP/subprocess calls added inside Python `async def` functions."""
        findings: List[DiffRiskFinding] = []
        for meta in metas:
            hunk = meta.hunk
            if not hunk.file_path.endswith(".py") or self._is_test_path(hunk.file_path):
                continue

            in_async = "async def " in meta.header_context
            async_indent = 0
            new_line_no = hunk.new_start

            for raw in meta.raw_lines:
                if raw.startswith("-"):
                    continue
                code_line = raw[1:] if raw.startswith(("+", " ")) else raw
                m_async = _ASYNC_DEF_RE.match(code_line)
                m_sync = _SYNC_DEF_RE.match(code_line)

                if m_async:
                    in_async = True
                    async_indent = len(m_async.group(1))
                elif m_sync and len(m_sync.group(1)) <= async_indent:
                    in_async = False

                if raw.startswith("+") and in_async and not self._is_ignored_or_comment(code_line):
                    m_block = _BLOCKING_IN_ASYNC_RE.search(code_line)
                    if m_block:
                        findings.append(
                            DiffRiskFinding(
                                rule_id="ASYNC-005",
                                severity="high",
                                file_path=hunk.file_path,
                                line_hint=new_line_no,
                                title="Blocking Synchronous I/O or Sleep Inside `async def`",
                                detail=f"Synchronous `{m_block.group(1)}()` invoked inside an async coroutine, stalling the event loop.",
                                recommendation="Use `await asyncio.sleep(...)`, an async HTTP client, or offload blocking work via `asyncio.to_thread(...)`.",
                            )
                        )
                new_line_no += 1
        return findings

    @staticmethod
    def _parse_params_with_required(raw_params: str, is_py: bool) -> Tuple[List[str], List[str]]:
        if is_py:
            try:
                stub = f"def _f({raw_params}): pass"
                tree = ast.parse(stub)
                fn = tree.body[0]
                if isinstance(fn, ast.FunctionDef):
                    pos_args = [a.arg for a in fn.args.args]
                    num_defaults = len(fn.args.defaults)
                    req_pos = pos_args[: len(pos_args) - num_defaults] if num_defaults else list(pos_args)
                    kw_args = [a.arg for a in fn.args.kwonlyargs]
                    kw_req = [
                        a.arg
                        for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults)
                        if d is None
                    ]
                    return pos_args + kw_args, req_pos + kw_req
            except SyntaxError:
                pass

        all_names: List[str] = []
        req_names: List[str] = []
        for chunk in raw_params.split(","):
            part = chunk.strip()
            if not part or part in {"*", "/"}:
                continue
            has_default = "=" in part or "?:" in part or part.endswith("?")
            token = part.split(":")[0].split("=")[0].strip().lstrip("*").rstrip("?")
            if token:
                all_names.append(token)
                if not has_default and not part.startswith("*"):
                    req_names.append(token)
        return all_names, req_names

    @staticmethod
    def _is_test_path(path: str) -> bool:
        lower = path.lower()
        base = Path(lower).name
        return (
            "tests/" in lower
            or "test/" in lower
            or "__tests__/" in lower
            or base.startswith("test_")
            or base.endswith(("_test.py", "_test.go", ".test.ts", ".spec.ts", ".test.js", ".spec.js"))
        )
