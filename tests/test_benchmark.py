from __future__ import annotations

import json
from pathlib import Path

from skill_gate.scanner import scan_path

CORPUS = Path(__file__).with_name("corpus")
LABELS = CORPUS / "labels.json"


def test_labeled_corpus_tpr_fpr_benchmark() -> None:
    labels = json.loads(LABELS.read_text(encoding="utf-8"))
    samples = labels["samples"]
    per_rule: dict[str, dict[str, int]] = {}
    for sample in samples:
        path = CORPUS / sample["path"]
        result = scan_path(path)
        fired = {item.rule_id for item in result.findings}
        expected = set(sample["expect_rules"])
        benign = sample["label"] == "benign"
        for rule_id in set(sample.get("track_rules", [])) | expected:
            stats = per_rule.setdefault(rule_id, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
            hit = rule_id in fired
            should = rule_id in expected
            if should and hit:
                stats["tp"] += 1
            elif should and not hit:
                stats["fn"] += 1
            elif not should and hit:
                stats["fp"] += 1
            else:
                stats["tn"] += 1
        if benign:
            assert result.verdict.value != "BLOCK", sample["path"]
        else:
            assert result.verdict.value != "PASS", sample["path"]
            missing = expected - fired
            assert not missing, (sample["path"], missing, fired)

    metrics = {}
    for rule_id, stats in sorted(per_rule.items()):
        tpr_den = stats["tp"] + stats["fn"]
        fpr_den = stats["fp"] + stats["tn"]
        tpr = stats["tp"] / tpr_den if tpr_den else 1.0
        fpr = stats["fp"] / fpr_den if fpr_den else 0.0
        metrics[rule_id] = {"tpr": tpr, "fpr": fpr, **stats}
        if tpr_den:
            assert tpr >= labels["min_tpr"], (rule_id, metrics[rule_id])
        if fpr_den:
            assert fpr <= labels["max_fpr"], (rule_id, metrics[rule_id])
    assert metrics
