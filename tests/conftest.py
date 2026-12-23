from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def skill_dir(tmp_path: Path) -> Path:
    root = tmp_path / "clean-skill"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "# Clean skill\n\nSummarize a local markdown note. No network, no secrets.\n",
        encoding="utf-8",
    )
    (root / "helper.py").write_text(
        "def summarize(text: str) -> str:\n    return text.strip()\n",
        encoding="utf-8",
    )
    return root
