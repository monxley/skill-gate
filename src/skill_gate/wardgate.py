"""Wardgate integration helpers and the skill-gate/v1 preflight contract."""

from __future__ import annotations

from typing import Any

from skill_gate.models import SCHEMA_VERSION, ScanResult, Verdict, verdict_exit_code

WARDGATE_POLICY_HEADER = (
    "# Least-privilege starter policy emitted by skill-gate for monxley/wardgate.\n"
    "# Review and tighten before production. Unknown fields are rejected by Wardgate.\n"
)


def emit_wardgate_policy(result: ScanResult | None = None) -> str:
    """Return a minimal Wardgate v1 YAML policy compatible with deny_unknown_fields."""
    verdict = result.verdict.value if result is not None else "UNKNOWN"
    digest = result.bundle_sha256 if result is not None else ""
    lines = [
        WARDGATE_POLICY_HEADER.rstrip(),
        f"# skill-gate verdict: {verdict}",
    ]
    if digest:
        lines.append(f"# skill-gate bundle_sha256: {digest}")
    lines.extend(
        [
            "version: 1",
            "defaults:",
            "  action: deny",
            "  max_calls: 100",
            "  max_payload_bytes: 65536",
            "  rate_per_second: 5",
            "  burst: 10",
            "  redact_secrets_in_responses: true",
            "  tools_list: warn",
            "sandbox:",
            "  read_only: []",
            "  read_write: []",
            "  tcp_ports: []",
            "tools:",
            '  - name: "*"',
            "    action: deny",
            "",
        ]
    )
    return "\n".join(lines)


def wardgate_preflight_summary(result: ScanResult) -> dict[str, Any]:
    """Stable contract a Wardgate preflight hook can consume without scraping text."""
    block_reasons = [
        finding.rule_id
        for finding in result.sorted_findings()
        if finding.severity.value in {"HIGH", "CRITICAL"}
    ]
    warn_reasons = [
        finding.rule_id
        for finding in result.sorted_findings()
        if finding.severity.value == "MEDIUM"
    ]
    allow_install = result.verdict is Verdict.PASS and result.error is None
    return {
        "schema": SCHEMA_VERSION,
        "tool": "skill-gate",
        "version": result.tool_version,
        "target": result.target,
        "bundle_sha256": result.bundle_sha256,
        "verdict": result.verdict.value,
        "exit_code": verdict_exit_code(result.verdict) if result.error is None else 2,
        "allow_install": allow_install,
        "block_reasons": block_reasons,
        "warn_reasons": warn_reasons,
        "recommended_fail_closed": result.verdict is not Verdict.PASS,
        "policy_yaml": emit_wardgate_policy(result),
    }
