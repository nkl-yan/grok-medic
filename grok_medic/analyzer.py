"""Multi-language CI failure log & JUnit XML parser, AST/structural scope extractor, and Git blame correlator."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from grok_medic.models import FailureAnalysis, FailureCluster, FailureSignal, StackFrame


# CI log sanitization: ANSI escape codes & GitHub Actions / runner ISO-8601 line timestamps
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CI_TIMESTAMP_PREFIX_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+(?:##\[(?:error|warning|debug)\])?",
    re.MULTILINE,
)

# Stack frame regexes across Python, TypeScript/JS (Vitest/Jest/Node), Go, and Rust
_PY_FRAME_RE = re.compile(r'File "([^"]+)", line (\d+)(?:, in ([^\s\n]+))?')
_PY_SHORT_RE = re.compile(r"^([A-Za-z0-9_./\\-]+\.py):(\d+):\s*(?:in\s+([^\s:]+))?", re.MULTILINE)
_JS_FRAME_RE = re.compile(
    r"at\s+(?:([^\s(]+)\s+\()?([A-Za-z0-9_./\\-]+\.(?:ts|tsx|js|jsx|mjs|cjs)):(\d+):(\d+)\)?",
)
_RS_FRAME_RE = re.compile(r"-->\s+([A-Za-z0-9_./\\-]+\.rs):(\d+):(\d+)")
_GO_FRAME_RE = re.compile(r"^\s*([A-Za-z0-9_./\\-]+\.go):(\d+)\b", re.MULTILINE)

# Failed test identifiers across test runners
_PYTEST_FAIL_RE = re.compile(r"^FAILED\s+([^\s]+?)(?:\s+-\s+(.+))?$", re.MULTILINE)
_UNITTEST_FAIL_RE = re.compile(r"^(?:FAIL|ERROR):\s+([a-zA-Z0-9_]+)\s+\(([^)]+)\)", re.MULTILINE)
_JEST_FAIL_RE = re.compile(r"^\s*(?:FAIL|✕|×)\s+(.+)$", re.MULTILINE)
_CARGO_FAIL_RE = re.compile(r"^test\s+([a-zA-Z0-9_:]+)\s+\.\.\.\s+FAILED$", re.MULTILINE)
_GO_FAIL_RE = re.compile(r"^---\s+FAIL:\s+([A-Za-z0-9_/]+)", re.MULTILINE)

# Common exception lines
_EXCEPTION_RE = re.compile(
    r"^(?:E\s+)?([A-Za-z0-9_.]*(?:Error|Exception|Failure|Timeout|Panic))[ \t]*:[ \t]*(.+)$",
    re.MULTILINE,
)

# Structural enclosing scope patterns for TS/JS, Rust, and Go
_TS_SCOPE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:"
    r"function\s+([A-Za-z_$][A-Za-z0-9_$]*)"
    r"|(?:describe|it|test)\(\s*['\"`]([^'\"`]+)['\"`]"
    r"|(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"
    r"|(?:public|private|protected|static|async)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
    r")"
)
_RS_SCOPE_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
_GO_SCOPE_RE = re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)")

# Heuristic signals for flakiness vs deterministic bugs
_SIGNAL_PATTERNS: List[Tuple[re.Pattern[str], str, str, str, float]] = [
    (
        re.compile(r"(timeout|timed out|exceeded \d+\s*ms|DeadlineExceeded|asyncio\.TimeoutError)", re.IGNORECASE),
        "flaky_timing",
        "high",
        "Execution or async wait exceeded deadline; common symptom of unmocked timers, clock drift, or slow CI runners.",
        0.45,
    ),
    (
        re.compile(r"(retry|retries exhausted|backoff|MaxRetries|attempt \d+ of \d+|flaky)", re.IGNORECASE),
        "retry_exhaustion",
        "high",
        "Retry loop or jitter/backoff boundary failed; inspect backoff timing assertions, mock clock determinism, or transient error handling.",
        0.40,
    ),
    (
        re.compile(r"(EADDRINUSE|address already in use|connection reset|ECONNREFUSED|pool exhausted|deadlock|race detected)", re.IGNORECASE),
        "resource_contention",
        "high",
        "Socket, connection pool, or shared concurrency resource collision detected across parallel test workers.",
        0.50,
    ),
    (
        re.compile(r"(AssertionError|expect\(.*\)\.to|assert\s+.+==)", re.IGNORECASE),
        "assertion_mismatch",
        "medium",
        "Explicit value or state assertion mismatch.",
        0.10,
    ),
    (
        re.compile(r"(TypeError|AttributeError|KeyError|NullPointer|cannot read properties of undefined)", re.IGNORECASE),
        "type_runtime",
        "medium",
        "Null/undefined dereference or schema contract mismatch at runtime.",
        0.05,
    ),
]


def sanitize_ci_log(raw_log: str) -> str:
    """Strips ANSI escape sequences and GitHub Actions ISO-8601 runner prefixes."""
    no_ansi = _ANSI_ESCAPE_RE.sub("", raw_log)
    no_cr = no_ansi.replace("\r\n", "\n")
    return _CI_TIMESTAMP_PREFIX_RE.sub("", no_cr)


class FailureLogAnalyzer:
    """Extracts structured stack frames, multi-language scopes, git blame commits, and flakiness signals."""

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        context_radius: int = 8,
        enable_git_blame: bool = True,
    ) -> None:
        self.workspace_root = Path(workspace_root or os.getcwd()).resolve()
        self.context_radius = context_radius
        self.enable_git_blame = enable_git_blame

    def analyze(self, raw_log: str) -> FailureAnalysis:
        stripped = raw_log.lstrip()
        if stripped.startswith("<?xml") or stripped.startswith("<testsuite"):
            return self._analyze_junit_xml(raw_log)

        clean_log = sanitize_ci_log(raw_log)
        framework = self._detect_framework(clean_log)
        failed_tests = self._extract_failed_tests(clean_log)
        exc_type, err_msg = self._extract_exception(clean_log)
        frames = self._extract_frames(clean_log)
        signals, flakiness_score = self._detect_signals(clean_log)

        excerpt_lines = [line for line in clean_log.strip().splitlines() if line.strip()]
        raw_excerpt = "\n".join(excerpt_lines[-35:]) if excerpt_lines else ""

        clusters = self._build_clusters(failed_tests, frames, exc_type, err_msg)
        analysis = FailureAnalysis(
            framework=framework,
            failed_tests=failed_tests,
            exception_type=exc_type,
            error_message=err_msg,
            frames=frames,
            signals=signals,
            flakiness_score=flakiness_score,
            raw_excerpt=raw_excerpt,
            clusters=clusters,
        )
        self._populate_token_telemetry(raw_log, analysis)
        return analysis

    def _analyze_junit_xml(self, xml_text: str) -> FailureAnalysis:
        # Guard against XML entity expansion bombs (XXE / Billion Laughs)
        if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
            raise ValueError("Refusing to parse JUnit XML containing DOCTYPE or ENTITY declarations.")

        root = ET.fromstring(xml_text)
        failed_tests: List[str] = []
        combined_traces: List[str] = []
        first_exc_type: Optional[str] = None
        first_err_msg: str = ""

        for testcase in root.iter("testcase"):
            classname = testcase.attrib.get("classname", "").strip()
            name = testcase.attrib.get("name", "unnamed_test").strip()
            full_name = f"{classname}::{name}" if classname else name

            for tag in ("failure", "error"):
                node = testcase.find(tag)
                if node is not None:
                    failed_tests.append(full_name)
                    etype = node.attrib.get("type")
                    msg = node.attrib.get("message", "").strip()
                    body = (node.text or "").strip()
                    if not first_exc_type and etype:
                        first_exc_type = etype
                    if not first_err_msg and (msg or body):
                        first_err_msg = msg or body.splitlines()[0]
                    combined_traces.append(f"FAILED {full_name}\n{etype or 'Failure'}: {msg}\n{body}")

        synthesized_log = sanitize_ci_log("\n\n".join(combined_traces))
        frames = self._extract_frames(synthesized_log)
        signals, flakiness_score = self._detect_signals(synthesized_log)
        if not first_exc_type or not first_err_msg:
            ext_type, ext_msg = self._extract_exception(synthesized_log)
            first_exc_type = first_exc_type or ext_type
            first_err_msg = first_err_msg or ext_msg

        excerpt_lines = [ln for ln in synthesized_log.splitlines() if ln.strip()]
        raw_excerpt = "\n".join(excerpt_lines[-30:]) if excerpt_lines else ""
        clusters = self._build_clusters(failed_tests, frames, first_exc_type, first_err_msg)

        analysis = FailureAnalysis(
            framework="junit-xml",
            failed_tests=failed_tests[:20],
            exception_type=first_exc_type,
            error_message=first_err_msg or "JUnit XML test failure",
            frames=frames,
            signals=signals,
            flakiness_score=flakiness_score,
            raw_excerpt=raw_excerpt,
            clusters=clusters,
        )
        self._populate_token_telemetry(xml_text, analysis)
        return analysis

    def _detect_framework(self, log: str) -> str:
        lower = log.lower()
        if (
            "pytest" in lower
            or "test session starts" in lower
            or re.search(r"={3,}\s*failures\s*={3,}", lower)
            or re.search(r"^failed\s+\S+::\S+", lower, re.MULTILINE)
        ):
            return "pytest"
        if (
            "vitest" in lower
            or "test files " in lower
            or re.search(r"\brun\s+v\d+\.\d+", lower)
        ):
            return "vitest"
        if (
            "jest" in lower
            or "expect(" in lower
            or re.search(r"\b(?:fail|pass)\s+\S+\.(?:test|spec)\.(?:ts|tsx|js|jsx)\b", lower)
        ):
            return "jest/vitest"
        if "cargo test" in lower or "panicked at" in lower:
            return "cargo-test"
        if "--- fail:" in lower and ".go:" in lower:
            return "go-test"
        if "traceback (most recent call last)" in lower:
            return "python-unittest"
        return "generic-ci"

    def _extract_failed_tests(self, log: str) -> List[str]:
        found: List[str] = []
        for match in _PYTEST_FAIL_RE.finditer(log):
            found.append(match.group(1).strip())
        for match in _UNITTEST_FAIL_RE.finditer(log):
            found.append(f"{match.group(2)}.{match.group(1)}")
        for match in _CARGO_FAIL_RE.finditer(log):
            found.append(match.group(1).strip())
        for match in _GO_FAIL_RE.finditer(log):
            found.append(match.group(1).strip())
        if not found:
            for match in _JEST_FAIL_RE.finditer(log):
                candidate = match.group(1).strip()
                if len(candidate) < 140:
                    found.append(candidate)
        seen = set()
        unique: List[str] = []
        for item in found:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        return unique[:20]

    def _extract_exception(self, log: str) -> Tuple[Optional[str], str]:
        matches = list(_EXCEPTION_RE.finditer(log))
        if matches:
            last = matches[-1]
            return last.group(1).strip(), last.group(2).strip()

        pytest_matches = list(_PYTEST_FAIL_RE.finditer(log))
        for m in reversed(pytest_matches):
            if m.group(2):
                reason = m.group(2).strip()
                if ":" in reason:
                    etype, msg = reason.split(":", 1)
                    return etype.strip(), msg.strip()
                return None, reason

        lines = [ln.strip() for ln in log.splitlines() if ln.strip()]
        return None, (lines[-1] if lines else "Unknown test failure")

    def _extract_frames(self, log: str) -> List[StackFrame]:
        raw_candidates: List[Tuple[str, int, Optional[str], str]] = []

        for m in _PY_FRAME_RE.finditer(log):
            raw_candidates.append((m.group(1), int(m.group(2)), m.group(3), "python"))
        for m in _PY_SHORT_RE.finditer(log):
            raw_candidates.append((m.group(1), int(m.group(2)), m.group(3), "python"))
        for m in _JS_FRAME_RE.finditer(log):
            raw_candidates.append((m.group(2), int(m.group(3)), m.group(1), "typescript/javascript"))
        for m in _RS_FRAME_RE.finditer(log):
            raw_candidates.append((m.group(1), int(m.group(2)), None, "rust"))
        for m in _GO_FRAME_RE.finditer(log):
            raw_candidates.append((m.group(1), int(m.group(2)), None, "go"))

        frames: List[StackFrame] = []
        seen = set()
        for file_path, line_no, symbol, lang in raw_candidates:
            normalized = file_path.strip()
            key = (normalized, line_no)
            if key in seen:
                continue
            seen.add(key)

            resolved = self._resolve_workspace_path(normalized)
            rel_display = self._display_path(resolved, normalized)
            enclosing_scope, excerpt = self._extract_source_context(resolved, line_no, lang)
            last_commit = self._lookup_last_commit(resolved, line_no) if self.enable_git_blame else None

            frames.append(
                StackFrame(
                    file_path=rel_display,
                    line_number=line_no,
                    symbol=symbol,
                    code_excerpt=excerpt,
                    enclosing_scope=enclosing_scope,
                    language=lang,
                    last_commit=last_commit,
                )
            )

        local_frames = [
            f
            for f in frames
            if "site-packages" not in f.file_path and "node_modules" not in f.file_path
        ]
        selected = local_frames if local_frames else frames
        return selected[-8:]

    def _resolve_workspace_path(self, raw_path: str) -> Optional[Path]:
        candidate = Path(raw_path)
        if candidate.is_absolute() and candidate.is_file():
            return candidate.resolve()
        joined = (self.workspace_root / raw_path).resolve()
        if joined.is_file():
            return joined
        return None

    def _display_path(self, resolved: Optional[Path], fallback: str) -> str:
        if resolved is not None:
            try:
                return str(resolved.relative_to(self.workspace_root))
            except ValueError:
                return str(resolved)
        return fallback

    def _extract_source_context(
        self, resolved: Optional[Path], line_number: int, language: str
    ) -> Tuple[Optional[str], Optional[str]]:
        if resolved is None or not resolved.is_file():
            return None, None
        try:
            source = resolved.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None, None

        lines = source.splitlines()
        if not (1 <= line_number <= len(lines)):
            return None, None

        if language == "python":
            ast_scope, ast_excerpt = self._extract_python_ast_scope(source, lines, line_number)
            if ast_excerpt:
                return ast_scope, ast_excerpt

        # Non-Python structural enclosing symbol extraction (TypeScript/JS, Rust, Go)
        struct_scope = self._find_structural_enclosing_scope(lines, line_number, language)
        start = max(1, line_number - self.context_radius)
        end = min(len(lines), line_number + self.context_radius)
        formatted = self._format_numbered_excerpt(lines, start, end, highlight_line=line_number)
        return struct_scope, formatted

    @staticmethod
    def _find_structural_enclosing_scope(
        lines: List[str], target_line: int, language: str
    ) -> Optional[str]:
        pattern: Optional[re.Pattern[str]] = None
        if language == "typescript/javascript":
            pattern = _TS_SCOPE_RE
        elif language == "rust":
            pattern = _RS_SCOPE_RE
        elif language == "go":
            pattern = _GO_SCOPE_RE

        if pattern is None:
            return None

        for idx in range(target_line - 1, max(-1, target_line - 80), -1):
            m = pattern.search(lines[idx])
            if m:
                for grp in m.groups():
                    if grp:
                        return grp.strip()
        return None

    def _extract_python_ast_scope(
        self, source: str, lines: List[str], target_line: int
    ) -> Tuple[Optional[str], Optional[str]]:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None, None

        best_node: Optional[ast.AST] = None
        scope_chain: List[str] = []

        def visit(node: ast.AST, chain: List[str]) -> None:
            nonlocal best_node, scope_chain
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    start = getattr(child, "lineno", 0)
                    end = getattr(child, "end_lineno", start)
                    if start <= target_line <= end:
                        next_chain = chain + [child.name]
                        best_node = child
                        scope_chain = next_chain
                        visit(child, next_chain)
                else:
                    visit(child, chain)

        visit(tree, [])
        if best_node is None:
            return None, None

        start = getattr(best_node, "lineno", max(1, target_line - self.context_radius))
        end = getattr(best_node, "end_lineno", min(len(lines), target_line + self.context_radius))
        if end - start > 36:
            sig_line = f"{start:4d} | {lines[start - 1]}"
            win_start = max(start + 1, target_line - 12)
            win_end = min(end, target_line + 12)
            body = self._format_numbered_excerpt(lines, win_start, win_end, highlight_line=target_line)
            return ".".join(scope_chain), f"{sig_line}\n  ... |\n{body}"

        return ".".join(scope_chain), self._format_numbered_excerpt(
            lines, start, end, highlight_line=target_line
        )

    def _lookup_last_commit(self, resolved: Optional[Path], line_number: int) -> Optional[str]:
        if resolved is None or not resolved.is_file():
            return None
        try:
            rel_path = str(resolved.relative_to(self.workspace_root))
        except ValueError:
            return None

        try:
            proc = subprocess.run(
                [
                    "git",
                    "log",
                    "-n",
                    "1",
                    "--no-patch",
                    "--pretty=format:%h (%an, %cs): %s",
                    f"-L{line_number},{line_number}:{rel_path}",
                ],
                cwd=str(self.workspace_root),
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                first_line = proc.stdout.strip().splitlines()[0].strip()
                if first_line:
                    return first_line
        except (OSError, subprocess.TimeoutExpired):
            return None
        return None

    @staticmethod
    def _build_clusters(
        failed_tests: List[str],
        frames: List[StackFrame],
        exc_type: Optional[str],
        err_msg: str,
    ) -> List[FailureCluster]:
        if not failed_tests and not frames:
            return []
        root_frame = frames[-1] if frames else None
        root_loc = f"{root_frame.file_path}:{root_frame.line_number}" if root_frame else "unknown:0"
        exc_sig = f"{exc_type or 'TestFailure'}: {err_msg[:90]}"
        tests = failed_tests or ["unnamed_ci_failure"]
        return [
            FailureCluster(
                cluster_id="cluster-1",
                root_location=root_loc,
                exception_signature=exc_sig,
                failed_tests=tests,
                count=len(tests),
            )
        ]

    @staticmethod
    def _populate_token_telemetry(raw_input: str, analysis: FailureAnalysis) -> None:
        # Standard ~4 chars/token heuristic for English/code logs
        raw_tokens = max(1, len(raw_input) // 4)
        compact_dict = {
            "framework": analysis.framework,
            "failed_tests": analysis.failed_tests,
            "exception": f"{analysis.exception_type}: {analysis.error_message}",
            "frames": [
                {
                    "loc": f"{f.file_path}:{f.line_number}",
                    "scope": f.enclosing_scope,
                    "commit": f.last_commit,
                    "code": f.code_excerpt,
                }
                for f in analysis.frames
            ],
            "signals": [s.category for s in analysis.signals],
        }
        compact_tokens = max(1, len(json.dumps(compact_dict)) // 4)
        savings = max(0.0, (1.0 - (compact_tokens / raw_tokens)) * 100.0) if raw_tokens > compact_tokens else 0.0
        analysis.estimated_raw_tokens = raw_tokens
        analysis.estimated_compact_tokens = compact_tokens
        analysis.token_savings_pct = savings

    @staticmethod
    def _format_numbered_excerpt(
        lines: List[str], start: int, end: int, highlight_line: int
    ) -> str:
        out: List[str] = []
        for idx in range(start, end + 1):
            marker = ">>" if idx == highlight_line else "  "
            out.append(f"{marker}{idx:4d} | {lines[idx - 1]}")
        return "\n".join(out)

    def _detect_signals(self, log: str) -> Tuple[List[FailureSignal], float]:
        signals: List[FailureSignal] = []
        flakiness = 0.0
        for pattern, category, severity, summary, weight in _SIGNAL_PATTERNS:
            match = pattern.search(log)
            if match:
                evidence = match.group(0).strip()
                signals.append(
                    FailureSignal(
                        category=category,
                        severity=severity,
                        summary=summary,
                        evidence=evidence,
                        flakiness_weight=weight,
                    )
                )
                if category in {"flaky_timing", "retry_exhaustion", "resource_contention"}:
                    flakiness += weight

        return signals, min(0.95, flakiness)
