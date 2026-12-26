from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from skill_gate.cli import main

SCHEMA_PATH = Path(__file__).with_name("contract-schema.json")


def test_emitted_json_matches_contract_schema(tmp_path: Path, capsys: object) -> None:
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# ok\n\nLocal notes only.\n", encoding="utf-8")
    code = main(["scan", str(skill), "--json"])
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert code == 0
    report = json.loads(captured.out)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    _validate(report, schema, schema)


def _validate(instance: Any, schema: dict[str, Any], root: dict[str, Any]) -> None:
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/")
        _validate(instance, root["$defs"][ref.split("/")[-1]], root)
        return
    if "const" in schema:
        assert instance == schema["const"]
    if "enum" in schema:
        assert instance in schema["enum"]
    expected_type = schema.get("type")
    if expected_type == "object":
        assert isinstance(instance, dict)
        for key in schema.get("required", []):
            assert key in instance
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(instance) - set(props)
            assert not extra, extra
        for key, value in instance.items():
            if key in props:
                _validate(value, props[key], root)
    elif expected_type == "array":
        assert isinstance(instance, list)
        item_schema = schema.get("items", {})
        for item in instance:
            _validate(item, item_schema, root)
    elif expected_type == "string":
        assert isinstance(instance, str)
        if "minLength" in schema:
            assert len(instance) >= schema["minLength"]
        if "maxLength" in schema:
            assert len(instance) <= schema["maxLength"]
        if "pattern" in schema:
            import re

            assert re.search(schema["pattern"], instance)
    elif expected_type == "integer":
        assert isinstance(instance, int) and not isinstance(instance, bool)
        if "minimum" in schema:
            assert instance >= schema["minimum"]
    elif expected_type == "number":
        assert isinstance(instance, (int, float)) and not isinstance(instance, bool)
        if "minimum" in schema:
            assert instance >= schema["minimum"]
        if "maximum" in schema:
            assert instance <= schema["maximum"]
    elif expected_type == "boolean":
        assert isinstance(instance, bool)
