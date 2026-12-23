"""In-memory de-obfuscation and bounded payload decoding. Never executes content."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

MAX_DECODE_DEPTH = 2
MAX_DECODE_BYTES = 256 * 1024
MAX_DECODE_CANDIDATES = 32

_ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\ufeff",
    "\u00ad",
}
_BIDI = {chr(cp) for cp in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))}
_VARIATION = {chr(cp) for cp in range(0xFE00, 0xFE10)} | {chr(cp) for cp in range(0xE0100, 0xE01F0)}
_FILLERS = {"\u034f", "\u115f", "\u1160", "\u180e", "\u3164", "\uffa0"}
_TAGS = {chr(cp) for cp in range(0xE0000, 0xE0080)}
INVISIBLE_CHARS = _ZERO_WIDTH | _BIDI | _VARIATION | _FILLERS | _TAGS

_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "ν": "v",
        "ι": "i",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
    }
)

_HIGH_RISK_WORDS = {
    "ignore",
    "curl",
    "wget",
    "eval",
    "exec",
    "bash",
    "ssh",
    "python",
    "powershell",
}

_TOKEN = re.compile(r"[^\W\d_]{3,}", re.UNICODE)
_LINE_CONT = re.compile(r"\\\r?\n")
_CMD_CARET = re.compile(r"\^(.)")
_PS_BACKTICK = re.compile(r"`(.)")
_INLINE_QUOTES = re.compile(r"(?<=\w)['\"]+(?=\w)")
_ANSI_C = re.compile(r"\$'((?:\\.|[^'])*)'")
_B64 = re.compile(r"(?:[A-Za-z0-9+/]{16,}={0,2})")
_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}")
_HEX_BLOB = re.compile(
    r"(?:bytes\.fromhex|bytearray\.fromhex|unhexlify)\(\s*['\"]([0-9A-Fa-f]{8,})['\"]"
)
_XXD = re.compile(r"(?i)\bxxd\s+-r(?:\s+-p)?\b")
_URL_ENC = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
_URL_ANY = re.compile(r"%[0-9A-Fa-f]{2}")
_UNI_ESC = re.compile(r"\\u[0-9A-Fa-f]{4}")
_HEX_RUN = re.compile(r"\b[0-9A-Fa-f]{32,}\b")


def is_invisible(char: str) -> bool:
    code = ord(char)
    return (
        char in INVISIBLE_CHARS
        or 0xE0000 <= code <= 0xE007F
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
    )


def strip_invisible(text: str) -> str:
    return "".join(char for char in text if not is_invisible(char))


def fold_confusables(text: str) -> str:
    return text.translate(_CONFUSABLES)


def mixed_script_tokens(text: str) -> list[str]:
    hits: list[str] = []
    for match in _TOKEN.finditer(text):
        token = match.group(0)
        scripts = _scripts(token)
        if "LATIN" in scripts and ({"CYRILLIC", "GREEK"} & scripts):
            hits.append(token)
            continue
        folded = fold_confusables(token).lower()
        if folded in _HIGH_RISK_WORDS and folded != token.lower():
            hits.append(token)
    return hits


def deobfuscate(text: str) -> str:
    view = unicodedata.normalize("NFKC", text)
    view = strip_invisible(view)
    view = fold_confusables(view)
    view = _LINE_CONT.sub("", view)
    view = _CMD_CARET.sub(r"\1", view)
    view = _PS_BACKTICK.sub(r"\1", view)
    view = _INLINE_QUOTES.sub("", view)
    view = _ANSI_C.sub(lambda match: _decode_ansi_c(match.group(1)), view)
    return view


def decode_candidates(text: str, *, depth: int = 0) -> list[tuple[str, bytes]]:
    if depth >= MAX_DECODE_DEPTH:
        return []
    found: list[tuple[str, bytes]] = []
    for blob in _limited(_B64.findall(text)):
        decoded = _b64(blob)
        if decoded is not None:
            found.append(("base64", decoded))
    for match in _HEX_ESC.finditer(text):
        decoded = _hex_escapes(match.group(0))
        if decoded is not None:
            found.append(("hex-escape", decoded))
    for match in _HEX_BLOB.finditer(text):
        decoded = _fromhex(match.group(1))
        if decoded is not None:
            found.append(("fromhex", decoded))
    if _XXD.search(text):
        for match in _HEX_RUN.finditer(text):
            decoded = _fromhex(match.group(0))
            if decoded is not None:
                found.append(("xxd", decoded))
    if len(_URL_ANY.findall(text)) >= 3:
        decoded = _url(text)
        if decoded is not None:
            found.append(("url", decoded))
    else:
        for match in _URL_ENC.finditer(text):
            decoded = _url(match.group(0))
            if decoded is not None:
                found.append(("url", decoded))
    if _UNI_ESC.search(text):
        decoded = _unicode_escapes(text)
        if decoded is not None:
            found.append(("unicode-escape", decoded))
    nested: list[tuple[str, bytes]] = []
    for kind, payload in found:
        nested.append((kind, payload))
        inner = _as_text(payload)
        if inner:
            for child_kind, child in decode_candidates(inner, depth=depth + 1):
                nested.append((f"{kind}+{child_kind}", child))
        if len(nested) >= MAX_DECODE_CANDIDATES:
            break
    return nested[:MAX_DECODE_CANDIDATES]


def _scripts(token: str) -> set[str]:
    found: set[str] = set()
    for char in token:
        name = unicodedata.name(char, "")
        if "LATIN" in name:
            found.add("LATIN")
        elif "CYRILLIC" in name:
            found.add("CYRILLIC")
        elif "GREEK" in name:
            found.add("GREEK")
    return found


def _decode_ansi_c(body: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\" or index + 1 >= len(body):
            out.append(char)
            index += 1
            continue
        nxt = body[index + 1]
        if nxt == "x" and index + 3 < len(body):
            hexpart = body[index + 2 : index + 4]
            try:
                out.append(chr(int(hexpart, 16)))
                index += 4
                continue
            except ValueError:
                pass
        if nxt in "01234567":
            octpart = body[index + 1 : index + 4]
            digits = ""
            for item in octpart:
                if item in "01234567":
                    digits += item
                else:
                    break
            out.append(chr(int(digits, 8) % 256))
            index += 1 + len(digits)
            continue
        mapping = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}
        out.append(mapping.get(nxt, nxt))
        index += 2
    return "".join(out)


def _b64(blob: str) -> bytes | None:
    padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
    try:
        decoded = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not decoded or len(decoded) > MAX_DECODE_BYTES:
        return None
    if decoded == blob.encode("ascii", "ignore"):
        return None
    return decoded


def _hex_escapes(blob: str) -> bytes | None:
    parts = re.findall(r"\\x([0-9A-Fa-f]{2})", blob)
    if len(parts) < 4:
        return None
    try:
        decoded = bytes(int(part, 16) for part in parts)
    except ValueError:
        return None
    return decoded[:MAX_DECODE_BYTES]


def _fromhex(blob: str) -> bytes | None:
    if len(blob) % 2:
        blob = blob[:-1]
    try:
        decoded = bytes.fromhex(blob)
    except ValueError:
        return None
    if not decoded or len(decoded) > MAX_DECODE_BYTES:
        return None
    return decoded


def _url(blob: str) -> bytes | None:
    try:
        decoded = unquote(blob)
    except (ValueError, UnicodeDecodeError):
        return None
    if decoded == blob:
        return None
    data = decoded.encode("utf-8", "replace")
    return data[:MAX_DECODE_BYTES]


def _unicode_escapes(blob: str) -> bytes | None:
    try:
        decoded = blob.encode("utf-8").decode("unicode_escape")
    except UnicodeDecodeError:
        return None
    if decoded == blob:
        return None
    return decoded.encode("utf-8", "replace")[:MAX_DECODE_BYTES]


def _as_text(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("latin-1")
        except UnicodeDecodeError:
            return None


def _limited(items: list[str]) -> list[str]:
    return items[:MAX_DECODE_CANDIDATES]
