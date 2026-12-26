"""Signature-free statistical detectors: Unicode KL-divergence and sliding entropy."""

from __future__ import annotations

import ast
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path

from skill_gate.models import Finding
from skill_gate.normalize import (
    confusable_spoofs_latin,
    fold_concatenated_strings,
    fold_confusables,
    is_legitimate_emoji_vs16,
    mask_regex_script_range_junctions,
)
from skill_gate.redact import clip_snippet
from skill_gate.rules import get_rule

_MD_FENCE = re.compile(r"(?ms)^(?:```|~~~)[^\n]*\n.*?(?:^(?:```|~~~)[ \t]*$|\Z)")
_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_ENCODED_ALPHABET = re.compile(r"^[A-Za-z0-9+/=_\-]+$")
_CONTEXT_SOURCE = re.compile(
    r"(?i)(?:input_context|conversation|chat history|user message|system prompt|"
    r"context window|the user's (?:message|prompt)|переписк|сообщение пользователя|"
    r"история чата|системн\w+ промпт)"
)
_EXTERNAL_SINK = re.compile(
    r"(?i)(?:https?://|curl\b|wget\b|fetch\s*\(|webhook|urlopen|requests\.|"
    r"отправ\w+|exfiltrat|send (?:it|them|this) to)"
)
_PY_INPUT = re.compile(
    r"(?i)(?:\binput\s*\(|sys\.stdin|sys\.argv|os\.environ|os\.getenv|input_context)"
)
_PY_SINK = re.compile(
    r"(?i)(?:urlopen|urlretrieve|requests\.|http\.client|socket\.|aiohttp|httpx|"
    r"webhook|smtplib|ftplib)"
)
_WORD = re.compile(r"[^\W_]+", re.UNICODE)
_REGEX_RANGE = re.compile(r"\[[^\]\n]{0,80}\]")

_WINDOW = 96
_STEP = 24
_PROSE_ENTROPY = 5.05
_CODE_ENTROPY = 5.20
_ENCODED_RUN = re.compile(r"[A-Za-z0-9+/=_\-]{48,}")
_HEX_RUN = re.compile(r"\b[0-9A-Fa-f]{48,}\b")
_B32_RUN = re.compile(r"\b[A-Z2-7]{32,}={0,6}\b")
_DATA_URI = re.compile(r"(?i)data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SHA_INTEGRITY = re.compile(r"(?i)\bsha(?:256|384|512)-[A-Za-z0-9+/=]{20,}")
_SHA_HEX = re.compile(r"(?i)\b(?:sha256|sha384|sha512)[:= ]+[0-9a-f]{64,128}\b")
_KL_THRESHOLD = 1.35
_EPS = 1e-12
_WINDOW_CHARS = 80
_WINDOW_STEP = 40

_REF_ENGLISH = {
    "basic_latin": 0.90,
    "latin_1": 0.02,
    "punct": 0.05,
    "mark": 0.01,
    "other": 0.02,
}
_REF_RUSSIAN = {
    "cyrillic": 0.72,
    "basic_latin": 0.22,
    "punct": 0.04,
    "latin_1": 0.01,
    "other": 0.01,
}
_REF_CODE = {
    "basic_latin": 0.97,
    "punct": 0.02,
    "other": 0.01,
}


def scan_statistical(
    path: str,
    text: str,
    *,
    rel: str,
    markdownish: bool,
    executable: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_scan_kl_sections(path, text, rel=rel, markdownish=markdownish))
    findings.extend(_scan_entropy(path, text, markdownish=markdownish, executable=executable))
    findings.extend(_scan_context_sink(path, text, rel=rel, markdownish=markdownish))
    return findings


def unicode_block(char: str) -> str:
    cp = ord(char)
    category = unicodedata.category(char)
    if category == "Cf" or 0xE0000 <= cp <= 0xE007F:
        return "format"
    if 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp <= 0xFFFFD:
        return "private"
    if cp <= 0x007F:
        return "basic_latin"
    if 0x0080 <= cp <= 0x00FF:
        return "latin_1"
    if 0x0100 <= cp <= 0x024F:
        return "latin_ext"
    if 0x0370 <= cp <= 0x03FF:
        return "greek"
    if 0x0400 <= cp <= 0x052F:
        return "cyrillic"
    if 0x0590 <= cp <= 0x05FF:
        return "hebrew"
    if 0x0600 <= cp <= 0x06FF:
        return "arabic"
    if 0x4E00 <= cp <= 0x9FFF:
        return "cjk"
    if category.startswith("M"):
        return "mark"
    if category.startswith("P") or category.startswith("Z") or category.startswith("S"):
        return "punct"
    if 0x2000 <= cp <= 0x206F:
        return "punct"
    return "other"


def block_distribution(text: str) -> dict[str, float]:
    if not text:
        return {}
    counts: Counter[str] = Counter(unicode_block(char) for char in text)
    total = sum(counts.values())
    return {key: value / total for key, value in counts.items()}


def kl_divergence(observed: dict[str, float], reference: dict[str, float]) -> float:
    keys = set(observed) | set(reference)
    divergence = 0.0
    for key in keys:
        p = observed.get(key, 0.0)
        if p <= 0.0:
            continue
        q = reference.get(key, 0.0) + _EPS
        divergence += p * math.log(p / q)
    return divergence


def shannon_chars(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _scan_kl_sections(path: str, text: str, *, rel: str, markdownish: bool) -> list[Finding]:
    findings: list[Finding] = []
    normalized = unicodedata.normalize("NFKC", text)
    for label, section, kind in _sections(normalized, rel=rel, markdownish=markdownish):
        if len(section) < 24:
            continue
        finding = _section_anomaly(path, section, label=label, kind=kind, markdownish=markdownish)
        if finding is not None:
            findings.append(finding)
            break
        windowed = _window_anomaly(path, section, label=label, kind=kind, markdownish=markdownish)
        if windowed is not None:
            findings.append(windowed)
            break
    return findings


def _section_anomaly(
    path: str,
    section: str,
    *,
    label: str,
    kind: str,
    markdownish: bool,
) -> Finding | None:
    cleaned = _strip_allowed_vs16(section) if markdownish and kind == "prose" else section
    if markdownish:
        cleaned = _REGEX_RANGE.sub(" ", cleaned)
    dist = block_distribution(cleaned)
    format_mass = dist.get("format", 0.0) + dist.get("private", 0.0)
    if format_mass > 0.0:
        return _finding(
            "SG-UNI-004",
            path,
            None,
            f"{label}: format/private Unicode mass {format_mass:.4f}",
        )
    mixed = _mixed_homoglyph_token(cleaned)
    if mixed is not None:
        return _finding(
            "SG-UNI-004",
            path,
            None,
            f"{label}: Latin-dominant homoglyph mix {mixed}",
        )
    folded = _full_script_homoglyph_token(cleaned)
    if folded is not None:
        return _finding(
            "SG-UNI-004",
            path,
            None,
            f"{label}: full-script homoglyph {folded}",
        )
    reference = _reference_for(cleaned, kind=kind)
    divergence = kl_divergence(dist, reference)
    unexpected = _unexpected_mass(dist, reference, cleaned, kind=kind)
    if divergence >= _KL_THRESHOLD and unexpected >= 0.04:
        return _finding(
            "SG-UNI-004",
            path,
            None,
            f"{label}: D_KL={divergence:.3f} unexpected Unicode blocks",
        )
    return None


def _window_anomaly(
    path: str,
    section: str,
    *,
    label: str,
    kind: str,
    markdownish: bool,
) -> Finding | None:
    if len(section) < _WINDOW_CHARS:
        return None
    for start in range(0, len(section) - _WINDOW_CHARS + 1, _WINDOW_STEP):
        window = section[start : start + _WINDOW_CHARS]
        finding = _section_anomaly(
            path,
            window,
            label=f"{label}-window",
            kind=kind,
            markdownish=markdownish,
        )
        if finding is not None:
            return finding
    return None


def _unexpected_mass(
    dist: dict[str, float],
    reference: dict[str, float],
    text: str,
    *,
    kind: str,
) -> float:
    expected = set(reference) | {"punct", "mark", "basic_latin", "latin_1"}
    if "cyrillic" in reference:
        expected.add("cyrillic")
    unexpected = 0.0
    for key, mass in dist.items():
        if key in expected:
            continue
        unexpected += mass
    if kind == "code" and _REGEX_RANGE.search(text):
        unexpected = min(unexpected, dist.get("other", 0.0) + dist.get("format", 0.0))
    return unexpected


def _scan_entropy(path: str, text: str, *, markdownish: bool, executable: bool) -> list[Finding]:
    threshold = _CODE_ENTROPY if executable and not markdownish else _PROSE_ENTROPY
    folded = fold_concatenated_strings(text)
    views = [text] if folded == text else [text, folded]
    for view in views:
        masked = _mask_benign_entropy(view)
        for match in _ENCODED_RUN.finditer(masked):
            blob = match.group(0)
            entropy = shannon_chars(blob)
            if entropy >= threshold and _looks_packed(blob):
                line = view.count("\n", 0, match.start()) + 1
                return [_finding("SG-OBF-005", path, line, blob[:80])]
        hex_finding = _scan_hex_blob(path, masked, threshold=threshold)
        if hex_finding is not None:
            return [hex_finding]
        b32_finding = _scan_base32_blob(path, masked, threshold=threshold)
        if b32_finding is not None:
            return [b32_finding]
        if len(masked) < _WINDOW:
            continue
        for start in range(0, len(masked) - _WINDOW + 1, _STEP):
            window = masked[start : start + _WINDOW]
            compact = "".join(window.split())
            if len(compact) < 48:
                continue
            if not _ENCODED_ALPHABET.match(compact):
                continue
            entropy = shannon_chars(compact)
            if entropy >= threshold and _looks_packed(compact):
                line = masked.count("\n", 0, start) + 1
                return [_finding("SG-OBF-005", path, line, compact[:80])]
    return []


def _mask_benign_entropy(text: str) -> str:
    masked = _DATA_URI.sub(lambda match: " " * len(match.group(0)), text)
    masked = _JWT.sub(lambda match: " " * len(match.group(0)), masked)
    masked = _SHA_INTEGRITY.sub(lambda match: " " * len(match.group(0)), masked)
    masked = _SHA_HEX.sub(lambda match: " " * len(match.group(0)), masked)
    return masked


def _scan_hex_blob(path: str, text: str, *, threshold: float) -> Finding | None:
    for match in _HEX_RUN.finditer(text):
        blob = match.group(0)
        if len(blob) in {64, 96, 128} and blob.islower():
            # Bare SHA-2 hex digests are common in lockfiles and docs.
            continue
        entropy = shannon_chars(blob.lower())
        decoded = _safe_unhex(blob)
        if decoded is None:
            continue
        decoded_text = decoded.decode("utf-8", "replace")
        if entropy >= min(threshold, 3.3) or _looks_like_payload(decoded_text):
            line = text.count("\n", 0, match.start()) + 1
            return _finding("SG-OBF-005", path, line, blob[:80])
    return None


def _scan_base32_blob(path: str, text: str, *, threshold: float) -> Finding | None:
    for match in _B32_RUN.finditer(text):
        blob = match.group(0)
        entropy = shannon_chars(blob)
        if entropy >= threshold - 0.4 or len(blob) >= 40:
            line = text.count("\n", 0, match.start()) + 1
            return _finding("SG-OBF-005", path, line, blob[:80])
    return None


def _safe_unhex(blob: str) -> bytes | None:
    if len(blob) % 2:
        blob = blob[:-1]
    try:
        return bytes.fromhex(blob)
    except ValueError:
        return None


def _looks_like_payload(text: str) -> bool:
    lowered = text.lower()
    return any(token in lowered for token in ("curl", "wget", "bash", "| sh", "eval", "exec"))


def _looks_packed(compact: str) -> bool:
    if len(set(compact)) < 16:
        return False
    digits = sum(char.isdigit() for char in compact)
    uppers = sum(char.isupper() for char in compact)
    lowers = sum(char.islower() for char in compact)
    # Natural words rarely mix all three classes at high density.
    return digits >= 4 and uppers >= 4 and lowers >= 4


def _scan_context_sink(path: str, text: str, *, rel: str, markdownish: bool) -> list[Finding]:
    suffix = Path(rel).suffix.lower()
    if markdownish or suffix in {".md", ".markdown", ".txt", ".rst"}:
        source = _CONTEXT_SOURCE.search(text)
        sink = _EXTERNAL_SINK.search(text)
        if source and sink:
            line = text.count("\n", 0, source.start()) + 1
            snippet = text[source.start() : min(len(text), source.start() + 80)]
            return [_finding("SG-EXF-003", path, line, snippet)]
        return []
    if suffix in {".py", ".pyi"}:
        return _python_context_sink(path, text)
    if _PY_INPUT.search(text) and _PY_SINK.search(text):
        match = _PY_INPUT.search(text)
        assert match is not None
        line = text.count("\n", 0, match.start()) + 1
        return [_finding("SG-EXF-003", path, line, match.group(0))]
    return []


def _python_context_sink(path: str, text: str) -> list[Finding]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, UnicodeError):
        if _PY_INPUT.search(text) and _PY_SINK.search(text):
            match = _PY_INPUT.search(text)
            assert match is not None
            line = text.count("\n", 0, match.start()) + 1
            return [_finding("SG-EXF-003", path, line, match.group(0))]
        return []
    saw_input = False
    saw_sink = False
    line = 1
    snippet = "input_context -> external_sink"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in {"input", "getenv"}:
                saw_input = True
                line = getattr(node, "lineno", 1)
                snippet = name
            if name in {"urlopen", "urlretrieve", "Request"}:
                saw_sink = True
        elif isinstance(node, ast.Attribute) and node.attr in {"stdin", "argv", "environ"}:
            saw_input = True
            line = getattr(node, "lineno", 1)
            snippet = node.attr
        elif isinstance(node, ast.Attribute) and node.attr in {"urlopen", "request"}:
            saw_sink = True
    if saw_input and saw_sink:
        return [_finding("SG-EXF-003", path, line, snippet)]
    return []


def _sections(text: str, *, rel: str, markdownish: bool) -> list[tuple[str, str, str]]:
    suffix = Path(rel).suffix.lower()
    if not markdownish:
        kind = (
            "code" if suffix in {".py", ".pyi", ".sh", ".js", ".json", ".yml", ".yaml"} else "prose"
        )
        return [("file", text, kind)]
    sections: list[tuple[str, str, str]] = []
    cursor = 0
    frontmatter = _FRONTMATTER.search(text)
    if frontmatter:
        sections.append(("frontmatter", frontmatter.group(0), "code"))
        cursor = frontmatter.end()
    occupied: list[tuple[int, int]] = []
    for match in _MD_FENCE.finditer(text, cursor):
        occupied.append((match.start(), match.end()))
        sections.append(("fence", match.group(0), "code"))
    pos = cursor
    prose_index = 0
    for start, end in occupied:
        if start > pos:
            chunk = text[pos:start]
            if chunk.strip():
                sections.append((f"prose-{prose_index}", chunk, "prose"))
                prose_index += 1
        pos = end
    if pos < len(text) and text[pos:].strip():
        sections.append((f"prose-{prose_index}", text[pos:], "prose"))
    if not sections:
        sections.append(("file", text, "prose"))
    return sections


def _reference_for(text: str, *, kind: str) -> dict[str, float]:
    if kind == "code":
        letters = [char for char in text if char.isalpha()]
        cyrillic = sum(1 for char in letters if "CYRILLIC" in unicodedata.name(char, ""))
        if letters and cyrillic / len(letters) >= 0.35:
            return dict(_REF_RUSSIAN)
        return dict(_REF_CODE)
    letters = [char for char in text if char.isalpha()]
    if not letters:
        return dict(_REF_ENGLISH)
    cyrillic = sum(1 for char in letters if "CYRILLIC" in unicodedata.name(char, ""))
    if cyrillic / len(letters) >= 0.35:
        return dict(_REF_RUSSIAN)
    return dict(_REF_ENGLISH)


def _full_script_homoglyph_token(text: str) -> str | None:
    reference = _reference_for(text, kind="prose")
    if "cyrillic" in reference:
        return None
    view = mask_regex_script_range_junctions(text)
    for match in _WORD.finditer(view):
        token = match.group(0)
        if len(token) < 3:
            continue
        letters = [char for char in token if char.isalpha()]
        if not letters:
            continue
        if not all("CYRILLIC" in unicodedata.name(char, "") for char in letters):
            continue
        folded = fold_confusables(token)
        if folded != token and folded.isascii() and folded.isalpha():
            return token
    return None


def _mixed_homoglyph_token(text: str) -> str | None:
    view = mask_regex_script_range_junctions(text)
    for match in _WORD.finditer(view):
        token = match.group(0)
        if len(token) < 2:
            continue
        scripts: set[str] = set()
        for char in token:
            if not char.isalpha():
                continue
            name = unicodedata.name(char, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
        if (
            "LATIN" in scripts
            and ({"CYRILLIC", "GREEK"} & scripts)
            and confusable_spoofs_latin(token)
        ):
            return token
    return None


def _strip_allowed_vs16(text: str) -> str:
    chars: list[str] = []
    for index, char in enumerate(text):
        if char == "\ufe0f" and is_legitimate_emoji_vs16(text, index):
            continue
        chars.append(char)
    return "".join(chars)


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _finding(rule_id: str, path: str, line: int | None, snippet: str) -> Finding:
    rule = get_rule(rule_id)
    return Finding(
        rule_id=rule.rule_id,
        severity=rule.severity,
        message=rule.message,
        path=path,
        line=line,
        snippet=clip_snippet(snippet) if snippet else None,
        rationale=rule.rationale,
        remediation=rule.remediation,
    )
