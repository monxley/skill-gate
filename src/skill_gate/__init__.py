"""skill-gate: zero-dependency static scanner for third-party AI agent skills."""

from __future__ import annotations

__version__ = "0.2.0"

from skill_gate.models import Finding, ScanResult, Severity, Verdict
from skill_gate.scanner import ScanError, scan_path

__all__ = [
    "Finding",
    "ScanError",
    "ScanResult",
    "Severity",
    "Verdict",
    "__version__",
    "scan_path",
]
