"""CI failure analyzer, git diff risk linter, and MCP server for xAI Grok."""

from __future__ import annotations

__version__ = "0.3.0"

from grok_medic.analyzer import FailureLogAnalyzer, sanitize_ci_log
from grok_medic.diff_auditor import GitDiffAuditor
from grok_medic.models import (
    DiffAuditReport,
    FailureAnalysis,
    FailureCluster,
    GrokBuildTask,
    GrokDiagnosis,
)
from grok_medic.sarif import RULE_CATALOG, diff_report_to_sarif
from grok_medic.xai_client import XAIClient

__all__ = [
    "__version__",
    "FailureLogAnalyzer",
    "sanitize_ci_log",
    "GitDiffAuditor",
    "XAIClient",
    "FailureAnalysis",
    "FailureCluster",
    "DiffAuditReport",
    "GrokDiagnosis",
    "GrokBuildTask",
    "RULE_CATALOG",
    "diff_report_to_sarif",
]
