"""Data structures for test failure analysis, diff findings, and repair tasks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class StackFrame:
    file_path: str
    line_number: int
    symbol: Optional[str] = None
    code_excerpt: Optional[str] = None
    enclosing_scope: Optional[str] = None
    language: str = "unknown"
    last_commit: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FailureSignal:
    category: str  # e.g. "flaky_timing", "retry_exhaustion", "resource_contention", "assertion_mismatch", "type_runtime"
    severity: str  # "high", "medium", "low"
    summary: str
    evidence: str
    flakiness_weight: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FailureCluster:
    cluster_id: str
    root_location: str
    exception_signature: str
    failed_tests: List[str] = field(default_factory=list)
    count: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FailureAnalysis:
    framework: str
    failed_tests: List[str]
    exception_type: Optional[str]
    error_message: str
    frames: List[StackFrame] = field(default_factory=list)
    signals: List[FailureSignal] = field(default_factory=list)
    flakiness_score: float = 0.0  # 0.0 (deterministic bug) to 1.0 (highly likely flaky)
    raw_excerpt: str = ""
    clusters: List[FailureCluster] = field(default_factory=list)
    estimated_raw_tokens: int = 0
    estimated_compact_tokens: int = 0
    token_savings_pct: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework,
            "failed_tests": self.failed_tests,
            "exception_type": self.exception_type,
            "error_message": self.error_message,
            "frames": [f.to_dict() for f in self.frames],
            "signals": [s.to_dict() for s in self.signals],
            "flakiness_score": round(self.flakiness_score, 2),
            "clusters": [c.to_dict() for c in self.clusters],
            "token_telemetry": {
                "estimated_raw_tokens": self.estimated_raw_tokens,
                "estimated_compact_tokens": self.estimated_compact_tokens,
                "token_savings_pct": round(self.token_savings_pct, 1),
            },
            "raw_excerpt": self.raw_excerpt,
        }


@dataclass
class DiffHunk:
    file_path: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    added_lines: List[str] = field(default_factory=list)
    removed_lines: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DiffRiskFinding:
    rule_id: str
    severity: str  # "critical", "high", "medium", "low"
    file_path: str
    line_hint: Optional[int]
    title: str
    detail: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DiffAuditReport:
    files_changed: List[str]
    total_additions: int
    total_deletions: int
    risk_score: int  # 0 to 100
    risk_level: str  # "low", "moderate", "high", "critical"
    findings: List[DiffRiskFinding] = field(default_factory=list)
    hunks: List[DiffHunk] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "files_changed": self.files_changed,
            "total_additions": self.total_additions,
            "total_deletions": self.total_deletions,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "## Diff Risk Audit",
            "",
            f"- **Risk Score**: `{self.risk_score}/100` (**{self.risk_level.upper()}**)",
            f"- **Files Changed**: `{len(self.files_changed)}` (`+{self.total_additions}` / `-{self.total_deletions}`)",
            "",
        ]
        if not self.findings:
            lines.append("No risk findings detected.")
            return "\n".join(lines)

        lines.append("### Findings")
        lines.append("")
        for idx, finding in enumerate(self.findings, start=1):
            loc = f"{finding.file_path}:{finding.line_hint}" if finding.line_hint else finding.file_path
            lines.append(
                f"{idx}. **[{finding.severity.upper()}] {finding.title}** (`{finding.rule_id}` at `{loc}`)"
            )
            lines.append(f"   - **Detail**: {finding.detail}")
            lines.append(f"   - **Fix**: {finding.recommendation}")
        return "\n".join(lines)

    def to_github_annotations(self) -> str:
        """Emits GitHub Actions workflow annotation commands for inline PR diff comments."""
        if not self.findings:
            return "::notice title=Grok Medic Diff Audit::Zero risk findings detected (0/100)."
        lines: List[str] = []
        for f in self.findings:
            level = "error" if f.severity in {"critical", "high"} else "warning"
            line_part = f",line={f.line_hint}" if f.line_hint else ""
            safe_msg = f"{f.detail} Fix: {f.recommendation}".replace("\n", " ")
            lines.append(
                f"::{level} file={f.file_path}{line_part},title=[{f.rule_id}] {f.title}::{safe_msg}"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        from grok_medic.sarif import diff_report_to_sarif

        return diff_report_to_sarif(self)


@dataclass
class GrokDiagnosis:
    model: str
    mode: str  # "xai_api" or "offline_heuristic"
    root_cause: str
    confidence: float
    is_flaky: bool
    affected_files: List[str]
    fix_steps: List[str]
    verification_commands: List[str]
    suggested_patch_notes: str
    token_usage: Dict[str, int] = field(default_factory=dict)
    suggested_diff: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        flaky_badge = "Flaky / Non-Deterministic" if self.is_flaky else "Deterministic"
        lines = [
            "## CI Failure Diagnosis",
            "",
            f"- **Engine**: `{self.model}` (`{self.mode}`)",
            f"- **Classification**: **{flaky_badge}** (Confidence: `{int(self.confidence * 100)}%`)",
            f"- **Affected Files**: {', '.join(f'`{p}`' for p in self.affected_files) or '`unknown`'}",
            "",
            "### Root Cause",
            self.root_cause,
            "",
            "### Repair Plan",
        ]
        for idx, step in enumerate(self.fix_steps, start=1):
            lines.append(f"{idx}. {step}")
        if self.suggested_diff:
            lines.extend(["", "### Suggested Minimal Patch", "```diff", self.suggested_diff.strip(), "```"])
        if self.suggested_patch_notes:
            lines.extend(["", "### Patch Strategy", self.suggested_patch_notes])
        if self.verification_commands:
            lines.extend(["", "### Verification Commands", "```bash"])
            lines.extend(self.verification_commands)
            lines.append("```")
        return "\n".join(lines)


@dataclass
class GrokBuildTask:
    title: str
    branch_suggestion: str
    target_files: List[str]
    plan_steps: List[str]
    verification_commands: List[str]
    prompt: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            f"# Grok Build Task: {self.title}",
            "",
            f"- **Suggested Branch**: `{self.branch_suggestion}`",
            f"- **Target Files**: {', '.join(f'`{f}`' for f in self.target_files) or '`auto-detect`'}",
            "",
            "## Grok Build Prompt (Copy into `grok` CLI Plan Mode)",
            "```text",
            self.prompt,
            "```",
            "",
            "## Verification Gate",
            "```bash",
            *self.verification_commands,
            "```",
        ]
        return "\n".join(lines)
