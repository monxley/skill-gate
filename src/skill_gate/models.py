"""Typed scan models and deterministic JSON / SARIF serializers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Verdict(StrEnum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SCHEMA_VERSION = "skill-gate/v1"
SNIPPET_MAX = 140

EXIT_PASS = 0
EXIT_ERROR = 2
EXIT_WARN = 10
EXIT_BLOCK = 20


def verdict_exit_code(verdict: Verdict) -> int:
    match verdict:
        case Verdict.PASS:
            return EXIT_PASS
        case Verdict.WARN:
            return EXIT_WARN
        case Verdict.BLOCK:
            return EXIT_BLOCK
        case _:
            raise AssertionError(f"unhandled verdict: {verdict!r}")


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    path: str
    line: int | None = None
    snippet: str | None = None
    rationale: str = ""
    remediation: str = ""

    def sort_key(self) -> tuple[str, int, str, str]:
        return (self.path, self.line or 0, self.rule_id, self.message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "path": self.path,
            "rationale": self.rationale,
            "remediation": self.remediation,
        }
        if self.line is not None:
            payload["line"] = self.line
        if self.snippet is not None:
            payload["snippet"] = self.snippet
        return payload


@dataclass(slots=True)
class ScanResult:
    target: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    bundle_sha256: str = ""
    files_scanned: int = 0
    bytes_scanned: int = 0
    tool_version: str = "0.5.0"
    pin_verified: bool | None = None
    error: str | None = None
    metrics: dict[str, Any] | None = None

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda item: item.sort_key())

    def counts(self) -> dict[str, int]:
        counts = {level.value.lower(): 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity.value.lower()] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "tool": "skill-gate",
            "version": self.tool_version,
            "target": self.target,
            "bundle_sha256": self.bundle_sha256,
            "verdict": self.verdict.value,
            "exit_code": verdict_exit_code(self.verdict) if self.error is None else EXIT_ERROR,
            "files_scanned": self.files_scanned,
            "bytes_scanned": self.bytes_scanned,
            "summary": self.counts(),
            "findings": [item.to_dict() for item in self.sorted_findings()],
        }
        if self.pin_verified is not None:
            payload["pin_verified"] = self.pin_verified
        if self.error is not None:
            payload["error"] = self.error
        if self.metrics is not None:
            payload["metrics"] = self.metrics
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"

    def to_sarif(self) -> dict[str, Any]:
        rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for finding in self.sorted_findings():
            if finding.rule_id not in rules:
                rules[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.rule_id,
                    "shortDescription": {"text": finding.message},
                    "fullDescription": {"text": finding.rationale or finding.message},
                    "help": {"text": finding.remediation or finding.message},
                    "defaultConfiguration": {"level": _sarif_level(finding.severity)},
                    "properties": {"severity": finding.severity.value},
                }
            physical: dict[str, Any] = {"artifactLocation": {"uri": finding.path}}
            region = _sarif_region(finding)
            if region is not None:
                physical["region"] = region
            result = {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [{"physicalLocation": physical}],
            }
            results.append(result)
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "skill-gate",
                            "version": self.tool_version,
                            "informationUri": "https://github.com/monxley/skill-gate",
                            "rules": [rules[key] for key in sorted(rules)],
                        }
                    },
                    "invocations": [
                        {
                            "executionSuccessful": self.error is None,
                            "exitCode": (
                                verdict_exit_code(self.verdict)
                                if self.error is None
                                else EXIT_ERROR
                            ),
                        }
                    ],
                    "results": results,
                    "properties": {
                        "schema": SCHEMA_VERSION,
                        "verdict": self.verdict.value,
                        "bundle_sha256": self.bundle_sha256,
                        "target": self.target,
                    },
                }
            ],
        }

    def to_sarif_json(self) -> str:
        return json.dumps(self.to_sarif(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _sarif_region(finding: Finding) -> dict[str, Any] | None:
    if finding.line is None and not finding.snippet:
        return None
    start_line = finding.line if finding.line is not None and finding.line >= 1 else 1
    region: dict[str, Any] = {"startLine": start_line, "startColumn": 1}
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}
        region["endLine"] = start_line
        region["endColumn"] = max(2, len(finding.snippet) + 1)
    return region


def _sarif_level(severity: Severity) -> str:
    match severity:
        case Severity.CRITICAL | Severity.HIGH:
            return "error"
        case Severity.MEDIUM:
            return "warning"
        case Severity.LOW | Severity.INFO:
            return "note"
        case _:
            raise AssertionError(f"unhandled severity: {severity!r}")


def compute_verdict(findings: list[Finding]) -> Verdict:
    highest = Severity.INFO
    for finding in findings:
        if SEVERITY_RANK[finding.severity] > SEVERITY_RANK[highest]:
            highest = finding.severity
    if highest in {Severity.CRITICAL, Severity.HIGH}:
        return Verdict.BLOCK
    if highest is Severity.MEDIUM:
        return Verdict.WARN
    return Verdict.PASS
