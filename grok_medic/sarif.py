"""SARIF 2.1.0 report serializer."""

from __future__ import annotations

from typing import Any, Dict, List

from grok_medic.models import DiffAuditReport


RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "SEC-001": {
        "name": "HardcodedCredentialOrSecret",
        "shortDescription": "Hardcoded API key, bearer token, or secret literal in diff.",
        "fullDescription": "Detects credential literals and API token prefixes (xAI, sk-, GitHub PAT, AWS) added in source diffs.",
        "defaultLevel": "error",
        "securitySeverity": "9.1",
    },
    "FLAKY-002": {
        "name": "UnmockedTimingOrRetryMutation",
        "shortDescription": "Retry, timer, or concurrency primitive modified without deterministic test hooks.",
        "fullDescription": "Flags wall-clock sleep, retry loop, or parallel executor calls changed in production code without test coverage.",
        "defaultLevel": "warning",
        "securitySeverity": "4.5",
    },
    "COV-001": {
        "name": "MissingTestCoverageForCodeChange",
        "shortDescription": "Non-trivial production logic change without accompanying test updates.",
        "fullDescription": "Identifies pull requests modifying >=12 lines of production modules while touching zero test files.",
        "defaultLevel": "note",
        "securitySeverity": "3.0",
    },
    "API-003": {
        "name": "BreakingPublicFunctionSignature",
        "shortDescription": "Public function or method signature broke backward compatibility.",
        "fullDescription": "Detects removed parameters or newly required positional parameters added to public Python/TypeScript functions.",
        "defaultLevel": "error",
        "securitySeverity": "6.5",
    },
    "ERR-004": {
        "name": "SilentExceptionSwallowing",
        "shortDescription": "Bare except/pass or empty catch block silently swallows runtime errors.",
        "fullDescription": "Detects bare `except:` / `except Exception: pass` or empty JS/TS `catch {}` blocks that mask root-cause exceptions in CI.",
        "defaultLevel": "warning",
        "securitySeverity": "5.5",
    },
    "ASYNC-005": {
        "name": "BlockingCallInsideAsyncCoroutine",
        "shortDescription": "Synchronous blocking I/O or sleep invoked inside an async function.",
        "fullDescription": "Flags `time.sleep()`, synchronous `requests.*`, or blocking `subprocess.run()` added inside `async def` scopes, which stalls the event loop and induces flaky timeouts.",
        "defaultLevel": "error",
        "securitySeverity": "7.0",
    },
}

_SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def diff_report_to_sarif(report: DiffAuditReport, version: str = "0.3.0") -> Dict[str, Any]:
    """Converts a DiffAuditReport into a valid OASIS SARIF 2.1.0 JSON document."""
    rules_out: List[Dict[str, Any]] = []
    seen_rules = set()

    for finding in report.findings:
        if finding.rule_id in seen_rules:
            continue
        seen_rules.add(finding.rule_id)
        meta = RULE_CATALOG.get(
            finding.rule_id,
            {
                "name": finding.rule_id,
                "shortDescription": finding.title,
                "fullDescription": finding.detail,
                "defaultLevel": "warning",
                "securitySeverity": "5.0",
            },
        )
        rules_out.append(
            {
                "id": finding.rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["shortDescription"]},
                "fullDescription": {"text": meta["fullDescription"]},
                "defaultConfiguration": {"level": meta["defaultLevel"]},
                "properties": {
                    "tags": ["ci-reliability", "grok-medic"],
                    "security-severity": meta["securitySeverity"],
                },
            }
        )

    results_out: List[Dict[str, Any]] = []
    for finding in report.findings:
        region: Dict[str, int] = {"startLine": max(1, finding.line_hint or 1)}
        results_out.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {
                    "text": f"{finding.title}: {finding.detail} Recommendation: {finding.recommendation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.file_path,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": region,
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "grok-medic",
                        "version": version,
                        "informationUri": "https://docs.x.ai",
                        "rules": rules_out,
                    }
                },
                "results": results_out,
            }
        ],
    }
