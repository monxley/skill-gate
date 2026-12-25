"""Comment masking for executable scripts. Never executes scanned content."""

from __future__ import annotations

import io
import tokenize
from pathlib import Path

_HASH_SUFFIXES = {".py", ".pyi", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1", ".php"}
_SLASH_SUFFIXES = {".js", ".mjs", ".cjs", ".ts"}


def mask_comments(text: str, rel: str, *, script_hint: str | None = None) -> str:
    """Replace comment text with spaces so offsets and line numbers stay stable."""
    style = _comment_style(rel, script_hint or text)
    if style == "python":
        return _mask_python_comments(text)
    if style == "hash":
        return _mask_hash_comments(text, shell_word=True)
    if style == "slash":
        return _mask_slash_comments(text)
    return text


def _comment_style(rel: str, text: str) -> str | None:
    suffix = Path(rel).suffix.lower()
    if suffix in {".py", ".pyi"}:
        return "python"
    if suffix in _HASH_SUFFIXES:
        return "hash"
    if suffix in _SLASH_SUFFIXES:
        return "slash"
    first = text.lstrip()[:80].lower()
    if first.startswith("#!"):
        if "python" in first:
            return "python"
        if any(token in first for token in ("bash", "zsh", "/sh", " pwsh")):
            return "hash"
        if "node" in first:
            return "slash"
    return None


def _mask_python_comments(text: str) -> str:
    # Tokenize a 1:1 sanitized view so CPython 3.12/3.13 cannot abort the scan
    # on lone CR + non-ASCII (UnicodeDecodeError) or unpaired surrogates.
    # Null bytes raise TokenError on some patch levels and SystemError on others
    # (CPython gh-140576) when the NUL follows a dedent.
    source = _tokenizer_source(text)
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError, UnicodeError, SystemError):
        # Fail closed: keep the original text so droppers cannot hide behind a
        # tokenizer crash, a broken coding cookie, or a NUL-byte payload.
        return text
    chars = list(text)
    line_starts = _line_starts(source)
    for token in tokens:
        if token.type != tokenize.COMMENT:
            continue
        start = _offset(line_starts, token.start)
        end = _offset(line_starts, token.end)
        for index in range(start, min(end, len(chars))):
            if chars[index] not in "\n\r":
                chars[index] = " "
    return "".join(chars)


def _tokenizer_source(text: str) -> str:
    """Return a same-length view that the stdlib tokenizer can consume safely."""
    chars: list[str] = []
    for char in text:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            chars.append("\ufffd")
        elif char == "\r":
            chars.append("\n")
        else:
            chars.append(char)
    return "".join(chars)


def _mask_hash_comments(text: str, *, shell_word: bool) -> str:
    chars = list(text)
    index = 0
    length = len(text)
    mode = "normal"
    subst_stack: list[tuple[str, int]] = []
    paren_depth = 0
    while index < length:
        char = text[index]
        nxt = text[index + 1] if index + 1 < length else ""
        if mode == "single":
            if char == "'":
                mode = "normal"
            index += 1
            continue
        if mode == "double":
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == "$" and nxt == "(":
                subst_stack.append((mode, paren_depth))
                mode = "normal"
                paren_depth = 1
                index += 2
                continue
            if char == '"':
                mode = "normal"
            index += 1
            continue
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char == "'":
            mode = "single"
            index += 1
            continue
        if char == '"':
            mode = "double"
            index += 1
            continue
        if char == "$" and nxt == "(":
            subst_stack.append((mode, paren_depth))
            mode = "normal"
            paren_depth = 1
            index += 2
            continue
        if subst_stack and char == "(":
            paren_depth += 1
            index += 1
            continue
        if subst_stack and char == ")":
            paren_depth -= 1
            if paren_depth <= 0:
                mode, paren_depth = subst_stack.pop()
            index += 1
            continue
        if char == "#" and _hash_starts_comment(text, index, shell_word=shell_word):
            while index < length and text[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        index += 1
    if mode != "normal" or subst_stack:
        return text
    return "".join(chars)


def _hash_starts_comment(text: str, index: int, *, shell_word: bool) -> bool:
    if not shell_word:
        return True
    if index == 0:
        return True
    prev = text[index - 1]
    return prev.isspace() or prev in ";|&()"


def _mask_slash_comments(text: str) -> str:
    chars = list(text)
    index = 0
    length = len(text)
    in_single = False
    in_double = False
    in_template = False
    while index < length:
        char = text[index]
        nxt = text[index + 1] if index + 1 < length else ""
        if in_single:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == "'":
                in_single = False
            index += 1
            continue
        if in_double:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                in_double = False
            index += 1
            continue
        if in_template:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == "`":
                in_template = False
            index += 1
            continue
        if char == "'":
            in_single = True
            index += 1
            continue
        if char == '"':
            in_double = True
            index += 1
            continue
        if char == "`":
            in_template = True
            index += 1
            continue
        if char == "/" and nxt == "/":
            while index < length and text[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if char == "/" and nxt == "*":
            chars[index] = " "
            chars[index + 1] = " "
            index += 2
            closed = False
            while index < length:
                if text[index] == "*" and index + 1 < length and text[index + 1] == "/":
                    chars[index] = " "
                    chars[index + 1] = " "
                    index += 2
                    closed = True
                    break
                if text[index] != "\n":
                    chars[index] = " "
                index += 1
            if not closed:
                return text
            continue
        index += 1
    if in_single or in_double or in_template:
        return text
    return "".join(chars)


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            starts.append(index + 1)
    return starts


def _offset(line_starts: list[int], position: tuple[int, int]) -> int:
    line, column = position
    if line <= 0:
        return 0
    if line > len(line_starts):
        return line_starts[-1] + column
    return line_starts[line - 1] + column
