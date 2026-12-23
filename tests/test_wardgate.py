from __future__ import annotations

from pathlib import Path

from skill_gate.scanner import scan_path
from skill_gate.wardgate import emit_wardgate_policy, wardgate_preflight_summary


def test_emitted_policy_matches_wardgate_v1_shape(skill_dir: Path) -> None:
    result = scan_path(skill_dir)
    policy = emit_wardgate_policy(result)
    assert policy.startswith("# Least-privilege")
    assert "\nversion: 1\n" in policy
    assert "action: deny" in policy
    assert "tcp_ports: []" in policy
    # Wardgate rejects unknown fields; keep the document to known keys.
    for forbidden in ("skill_gate:", "bundle_sha256:", "preflight:"):
        assert forbidden not in policy.split("version: 1", 1)[1]


def test_preflight_summary_contract(skill_dir: Path) -> None:
    result = scan_path(skill_dir)
    summary = wardgate_preflight_summary(result)
    assert summary["schema"] == "skill-gate/v1"
    assert summary["allow_install"] is True
    assert summary["verdict"] == "PASS"
    assert summary["bundle_sha256"] == result.bundle_sha256
    assert "policy_yaml" in summary
