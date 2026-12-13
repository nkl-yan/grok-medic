"""HTTP client for xAI Chat Completions (`https://api.x.ai/v1`) and Grok Build prompt builder."""

from __future__ import annotations

import json
import os
import random
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from grok_medic.models import (
    DiffAuditReport,
    FailureAnalysis,
    GrokBuildTask,
    GrokDiagnosis,
)


DEFAULT_XAI_BASE_URL = "https://api.x.ai/v1"
DEFAULT_XAI_MODEL = "grok-4.7"

_SYSTEM_PROMPT = """You are Grok Medic, an expert CI reliability & software engineering diagnostic agent built on xAI Grok.
Given structured test failure telemetry, AST-extracted source scopes, git blame commits, and optional git diff risk findings, output a strict JSON object with the exact schema:
{
  "root_cause": "Clear, specific technical explanation of why the failure occurred (reference exact files, lines, and symbols).",
  "confidence": 0.91,
  "is_flaky": true,
  "affected_files": ["path/to/file.py"],
  "fix_steps": ["Step 1...", "Step 2..."],
  "verification_commands": ["pytest path/to/test.py -q"],
  "suggested_patch_notes": "Concise code-level guidance on minimal, non-breaking fix.",
  "suggested_diff": "Optional minimal unified diff snippet illustrating the fix (or empty string)."
}
Return ONLY valid JSON without markdown code fences."""


class XAIClient:
    """Stdlib HTTP client for `https://api.x.ai/v1/chat/completions`."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_seconds: float = 45.0,
        max_retries: int = 3,
        reasoning_effort: Optional[str] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("XAI_API_KEY", "")
        self.base_url = (base_url or os.environ.get("XAI_BASE_URL") or DEFAULT_XAI_BASE_URL).rstrip("/")
        self.model = model or os.environ.get("XAI_MODEL") or DEFAULT_XAI_MODEL
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.reasoning_effort = reasoning_effort or os.environ.get("XAI_REASONING_EFFORT")

    def diagnose(
        self,
        analysis: FailureAnalysis,
        diff_report: Optional[DiffAuditReport] = None,
        force_offline: bool = False,
    ) -> GrokDiagnosis:
        """Runs xAI Grok API diagnosis when `XAI_API_KEY` is configured, or deterministic offline synthesis."""
        if force_offline or not self.api_key.strip():
            return self._synthesize_offline(analysis, diff_report)

        user_payload = self._build_diagnostic_payload(analysis, diff_report)
        raw_response = self._post_chat_completion(
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(user_payload, indent=2)},
            ],
            temperature=0.1,
        )

        content = (
            raw_response.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
        )
        parsed = self._extract_json_object(content)
        usage = raw_response.get("usage", {})

        affected = parsed.get("affected_files") or [f.file_path for f in analysis.frames]
        return GrokDiagnosis(
            model=raw_response.get("model", self.model),
            mode="xai_api",
            root_cause=str(parsed.get("root_cause") or analysis.error_message),
            confidence=float(parsed.get("confidence", 0.85)),
            is_flaky=bool(parsed.get("is_flaky", analysis.flakiness_score >= 0.4)),
            affected_files=list(dict.fromkeys(str(x) for x in affected)),
            fix_steps=[str(s) for s in parsed.get("fix_steps", [])] or ["Inspect failing frame and add regression test."],
            verification_commands=[str(c) for c in parsed.get("verification_commands", [])]
            or [self._default_verify_command(analysis)],
            suggested_patch_notes=str(parsed.get("suggested_patch_notes", "")),
            token_usage={
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(usage.get("total_tokens", 0)),
            },
            suggested_diff=str(parsed.get("suggested_diff", "")),
        )

    def generate_grok_build_task(
        self,
        analysis: FailureAnalysis,
        diagnosis: GrokDiagnosis,
    ) -> GrokBuildTask:
        """Generates a structured Plan Mode repair prompt tailored for xAI's `Grok Build` coding agent."""
        primary_test = analysis.failed_tests[0] if analysis.failed_tests else "ci-failure"
        slug = re.sub(r"[^a-z0-9]+", "-", primary_test.lower()).strip("-")[:36] or "ci-failure"
        prefix = "fix/flaky" if diagnosis.is_flaky else "fix/regression"
        branch = f"{prefix}-{slug}"

        target_files = diagnosis.affected_files or [f.file_path for f in analysis.frames]
        target_files = list(dict.fromkeys(target_files))[:6]

        verify_cmds = diagnosis.verification_commands or [self._default_verify_command(analysis)]
        cluster_note = ""
        if analysis.clusters and analysis.clusters[0].count > 1:
            cluster_note = f" (shared root cluster affecting {analysis.clusters[0].count} tests)"

        prompt_lines = [
            f"Fix the {'flaky ' if diagnosis.is_flaky else ''}CI test failure ({primary_test}){cluster_note} and prepare a clean patch.",
            "",
            "Diagnostic Context (from grok-medic):",
            f"- Framework: {analysis.framework}",
            f"- Exception: {analysis.exception_type or 'TestFailure'}: {analysis.error_message}",
            f"- Root Cause Hypothesis ({int(diagnosis.confidence * 100)}% confidence): {diagnosis.root_cause}",
            f"- Target Files: {', '.join(target_files) if target_files else 'inspect stack trace'}",
        ]
        blamed = [f"{f.file_path}:{f.line_number} -> {f.last_commit}" for f in analysis.frames if f.last_commit]
        if blamed:
            prompt_lines.append(f"- Recent Blame Commit: {blamed[-1]}")

        prompt_lines.extend(["", "Execution Plan Constraints:"])
        for idx, step in enumerate(diagnosis.fix_steps, start=1):
            prompt_lines.append(f"{idx}. {step}")
        prompt_lines.append(
            f"{len(diagnosis.fix_steps) + 1}. Run verification commands ({' && '.join(verify_cmds)}) and confirm zero regressions before finishing."
        )

        return GrokBuildTask(
            title=f"Repair {primary_test}",
            branch_suggestion=branch,
            target_files=target_files,
            plan_steps=diagnosis.fix_steps,
            verification_commands=verify_cmds,
            prompt="\n".join(prompt_lines),
        )

    def _post_chat_completion(
        self, messages: List[Dict[str, str]], temperature: float = 0.1
    ) -> Dict[str, Any]:
        url = f"{self.base_url}/chat/completions"
        req_payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "response_format": {"type": "json_object"},
        }
        if self.reasoning_effort in {"low", "medium", "high"}:
            req_payload["reasoning_effort"] = self.reasoning_effort

        body = json.dumps(req_payload).encode("utf-8")

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "grok-medic/0.3.0",
        }

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    return json.loads(raw)
            except urllib.error.HTTPError as exc:
                last_err = exc
                if exc.code in {429, 500, 502, 503, 504} and attempt + 1 < self.max_retries:
                    delay = (0.6 * (2 ** attempt)) + random.uniform(0.05, 0.25)
                    time.sleep(delay)  # noqa: S311
                    continue
                err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
                raise RuntimeError(f"xAI API HTTP {exc.code}: {err_body or exc.reason}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                last_err = exc
                if attempt + 1 < self.max_retries:
                    delay = (0.6 * (2 ** attempt)) + random.uniform(0.05, 0.25)
                    time.sleep(delay)  # noqa: S311
                    continue
                raise RuntimeError(f"xAI API connection failed: {exc}") from exc

        raise RuntimeError(f"xAI API request exhausted retries: {last_err}")

    @staticmethod
    def _build_diagnostic_payload(
        analysis: FailureAnalysis, diff_report: Optional[DiffAuditReport]
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "failure_analysis": analysis.to_dict(),
        }
        if diff_report is not None:
            payload["git_diff_audit"] = diff_report.to_dict()
        return payload

    @staticmethod
    def _extract_json_object(raw_text: str) -> Dict[str, Any]:
        cleaned = raw_text.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
            cleaned = re.sub(r"\s*```$", "", cleaned)
        try:
            data = json.loads(cleaned)
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
            if match:
                try:
                    data = json.loads(match.group(0))
                    if isinstance(data, dict):
                        return data
                except json.JSONDecodeError:
                    pass
        return {"root_cause": cleaned or "Unable to parse structured diagnosis."}

    def _synthesize_offline(
        self, analysis: FailureAnalysis, diff_report: Optional[DiffAuditReport]
    ) -> GrokDiagnosis:
        is_flaky = analysis.flakiness_score >= 0.4
        affected = list(dict.fromkeys(f.file_path for f in analysis.frames))
        if diff_report:
            for f in diff_report.files_changed:
                if f not in affected:
                    affected.append(f)

        top_frame = analysis.frames[-1] if analysis.frames else None
        loc_desc = (
            f" in `{top_frame.file_path}:{top_frame.line_number}`"
            + (
                f" (`{top_frame.enclosing_scope or top_frame.symbol}`)"
                if (top_frame.enclosing_scope or top_frame.symbol)
                else ""
            )
            if top_frame
            else ""
        )
        blame_desc = (
            f" Last touched by `{top_frame.last_commit}`."
            if (top_frame and top_frame.last_commit)
            else ""
        )

        exc_prefix = f"`{analysis.exception_type}`: " if analysis.exception_type else ""
        signal_notes = "; ".join(s.summary for s in analysis.signals[:2])

        root_cause = (
            f"{exc_prefix}{analysis.error_message}{loc_desc}.{blame_desc} "
            + (
                f"Heuristic telemetry: {signal_notes}"
                if signal_notes
                else "Failure localized via stack trace analysis."
            )
        )

        steps: List[str] = []
        if top_frame:
            steps.append(
                f"Inspect `{top_frame.file_path}` around line {top_frame.line_number}"
                + (f" inside `{top_frame.enclosing_scope}`." if top_frame.enclosing_scope else ".")
            )
        if is_flaky:
            steps.append(
                "Replace wall-clock sleeps, real network retries, or fixed port bindings with deterministic clock/jitter injection or ephemeral resources."
            )
            steps.append(
                "Re-run the failing test target repeatedly (e.g. 10x stress loop) to confirm non-deterministic race elimination."
            )
        else:
            steps.append(
                "Fix the contract or assertion mismatch at the failing call site while preserving backward-compatible function signatures."
            )
            steps.append(
                "Add a targeted unit test covering the edge-case input that triggered the exception."
            )

        if diff_report and diff_report.findings:
            top_finding = diff_report.findings[0]
            steps.append(
                f"Address diff audit finding `{top_finding.rule_id}` ({top_finding.title}) in `{top_finding.file_path}`."
            )

        verify_cmd = self._default_verify_command(analysis)
        patch_notes = (
            f"Compact AST extraction saved ~{analysis.token_savings_pct:.0f}% prompt tokens. "
            "Set `XAI_API_KEY` to enable deep multi-frame semantic reasoning via xAI `grok-4.7`."
        )

        return GrokDiagnosis(
            model=self.model,
            mode="offline_heuristic",
            root_cause=root_cause,
            confidence=0.78 if top_frame else 0.62,
            is_flaky=is_flaky,
            affected_files=affected[:6],
            fix_steps=steps,
            verification_commands=[verify_cmd],
            suggested_patch_notes=patch_notes,
            token_usage={"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        )

    @staticmethod
    def _default_verify_command(analysis: FailureAnalysis) -> str:
        target = analysis.failed_tests[0] if analysis.failed_tests else ""
        fw = analysis.framework
        if fw == "pytest":
            return f"pytest {target} -q".strip()
        if fw == "python-unittest":
            return "python3 -m unittest discover -v"
        if fw in {"vitest", "jest/vitest"}:
            return f"npx vitest run {target}".strip()
        if fw == "cargo-test":
            return f"cargo test {target}".strip()
        if fw == "go-test":
            return f"go test ./... -run {target}".strip()
        return "python3 -m unittest"
