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
_FILLERS = {
    "\u034f",
    "\u115f",
    "\u1160",
    "\u180e",
    "\u2800",
    "\u3164",
    "\uffa0",
}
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
        "ӏ": "l",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "һ": "h",
        "ԛ": "q",
        "ԝ": "w",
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
        "Һ": "H",
        "Ԛ": "Q",
        "Ԝ": "W",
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

# Two-letter tokens catch mixed-script spoofs such as Cyrillic 'оs' for os.system.
_TOKEN = re.compile(r"[^\W\d_]{2,}", re.UNICODE)
_VS16 = "\ufe0f"
# Conservative emoji/pictograph bases that may legally take emoji-presentation VS-16.
# ASCII letters, digits, and whitespace are intentionally excluded.
_EMOJI_VS16_BASE_RANGES = (
    (0x00A9, 0x00A9),
    (0x00AE, 0x00AE),
    (0x203C, 0x203C),
    (0x2049, 0x2049),
    (0x2122, 0x2122),
    (0x2139, 0x2139),
    (0x2194, 0x2199),
    (0x21A9, 0x21AA),
    (0x231A, 0x231B),
    (0x2328, 0x2328),
    (0x23CF, 0x23CF),
    (0x23E9, 0x23F3),
    (0x23F8, 0x23FA),
    (0x24C2, 0x24C2),
    (0x25AA, 0x25AB),
    (0x25B6, 0x25B6),
    (0x25C0, 0x25C0),
    (0x25FB, 0x25FE),
    (0x2600, 0x26FF),
    (0x2700, 0x27BF),
    (0x2934, 0x2935),
    (0x2B05, 0x2B07),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50),
    (0x2B55, 0x2B55),
    (0x3030, 0x3030),
    (0x303D, 0x303D),
    (0x3297, 0x3297),
    (0x3299, 0x3299),
    (0x1F000, 0x1FAFF),
)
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
_CONCAT_STRINGS = re.compile(r"""(['"])([^'"\\\n]{1,80})\1(?:\s*\+\s*(['"])([^'"\\\n]{1,80})\3)+""")
_B32 = re.compile(r"\b[A-Z2-7]{32,}={0,6}\b")


def is_invisible(char: str) -> bool:
    code = ord(char)
    return (
        char in INVISIBLE_CHARS
        or 0xE0000 <= code <= 0xE007F
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
    )


def is_variation_selector(char: str) -> bool:
    code = ord(char)
    return 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF


def is_emoji_vs16_base(char: str) -> bool:
    code = ord(char)
    return any(start <= code <= end for start, end in _EMOJI_VS16_BASE_RANGES)


def is_legitimate_emoji_vs16(text: str, index: int) -> bool:
    """True only for a single VS-16 immediately after an emoji/pictograph base.

    Variation selectors can smuggle payloads when they follow ASCII, repeat, or
    sit next to other invisible characters. Those cases stay blocked.
    """
    if index <= 0 or index >= len(text) or text[index] != _VS16:
        return False
    previous = text[index - 1]
    if is_invisible(previous) or is_variation_selector(previous):
        return False
    if not is_emoji_vs16_base(previous):
        return False
    return not (index + 1 < len(text) and is_variation_selector(text[index + 1]))


def strip_invisible(text: str) -> str:
    return "".join(char for char in text if not is_invisible(char))


def fold_confusables(text: str) -> str:
    return text.translate(_CONFUSABLES)


def mixed_script_tokens(text: str, *, prose: bool = False, regex_ranges: bool = False) -> list[str]:
    if regex_ranges:
        # Markdown may document bilingual regexes such as [a-zA-Zа-яА-Я].
        # Only the two-letter junction of adjacent script ranges is ignored.
        text = mask_regex_script_range_junctions(text)
    hits: list[str] = []
    for match in _TOKEN.finditer(text):
        token = match.group(0)
        scripts = _scripts(token)
        if "LATIN" in scripts and ({"CYRILLIC", "GREEK"} & scripts):
            if prose and "GREEK" not in scripts and not confusable_spoofs_latin(token):
                # Markdown prose may mix plainly distinct Cyrillic with Latin
                # brand or abbreviation tokens such as ЮKassa or КвN. Those
                # tokens stay mixed after confusable folding, so they cannot
                # impersonate an ASCII identifier, command, or domain.
                continue
            hits.append(token)
            continue
        folded = fold_confusables(token).lower()
        if folded in _HIGH_RISK_WORDS and folded != token.lower():
            hits.append(token)
    return hits


def mask_regex_script_range_junctions(text: str) -> str:
    """Blank Latin/Cyrillic/Greek junctions of adjacent ranges inside [...].

    `[a-zA-Zа-я]` contains the mixed token `Zа` only because a Latin range ends
    and a Cyrillic range begins. `[Zа]`, `[a-zоs]`, and `pаypal` inside a class
    are left unchanged so SG-UNI-003 still sees them.
    """
    if "[" not in text:
        return text
    chars = list(text)
    for open_at, close_at in _regex_char_class_spans(text):
        for index in _script_range_junction_indexes(text, open_at + 1, close_at):
            chars[index] = " "
            chars[index + 1] = " "
    return "".join(chars)


def confusable_spoofs_latin(token: str) -> bool:
    """True when confusable folding turns a mixed token into a Latin lookalike.

    Examples that spoof: pаypal -> paypal, сurl -> curl, оs -> os, Кassa -> Kassa.
    Examples that do not: ЮKassa stays ЮKassa (Ю is not a Latin lookalike);
    КвN folds to KвN and remains mixed because в is not a Latin lookalike.
    """
    folded = fold_confusables(token)
    if folded == token:
        return False
    folded_scripts = _scripts(folded)
    return "LATIN" in folded_scripts and not ({"CYRILLIC", "GREEK"} & folded_scripts)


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


def fold_concatenated_strings(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        parts = re.findall(r"""(['"])([^'"\\]*)\1""", match.group(0))
        return "'" + "".join(part[1] for part in parts) + "'"

    previous = None
    view = text
    while previous != view:
        previous = view
        view = _CONCAT_STRINGS.sub(_replace, view)
    return view


def decode_candidates(text: str, *, depth: int = 0) -> list[tuple[str, bytes]]:
    if depth >= MAX_DECODE_DEPTH:
        return []
    found: list[tuple[str, bytes]] = []
    folded = fold_concatenated_strings(text)
    sources = [text] if folded == text else [text, folded]
    for source in sources:
        found.extend(_decode_source(source))
        if len(found) >= MAX_DECODE_CANDIDATES:
            break
    nested: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()
    for kind, payload in found:
        if payload in seen:
            continue
        seen.add(payload)
        nested.append((kind, payload))
        inner = _as_text(payload)
        if inner:
            for child_kind, child in decode_candidates(inner, depth=depth + 1):
                nested.append((f"{kind}+{child_kind}", child))
        if len(nested) >= MAX_DECODE_CANDIDATES:
            break
    return nested[:MAX_DECODE_CANDIDATES]


def _decode_source(text: str) -> list[tuple[str, bytes]]:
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
    else:
        for match in _HEX_RUN.finditer(text):
            decoded = _fromhex(match.group(0))
            if decoded is not None and _mostly_text(decoded):
                found.append(("hex", decoded))
    for match in _B32.finditer(text):
        decoded = _b32(match.group(0))
        if decoded is not None:
            found.append(("base32", decoded))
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
    return found


def _regex_char_class_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    index = 0
    length = len(text)
    while index < length:
        if text[index] != "[" or _is_escaped(text, index):
            index += 1
            continue
        close_at = _regex_char_class_end(text, index)
        if close_at is None:
            index += 1
            continue
        spans.append((index, close_at))
        index = close_at + 1
    return spans


def _regex_char_class_end(text: str, open_at: int) -> int | None:
    index = open_at + 1
    length = len(text)
    if index < length and text[index] == "^":
        index += 1
    if index < length and text[index] == "]":
        index += 1
    while index < length:
        if text[index] == "]" and not _is_escaped(text, index):
            return index
        index += 1
    return None


def _script_range_junction_indexes(text: str, start: int, end: int) -> list[int]:
    ranges = _letter_ranges_in_class(text, start, end)
    junctions: list[int] = []
    for left, right in zip(ranges, ranges[1:], strict=False):
        left_end = left[1]
        right_start = right[0]
        if right_start != left_end + 1:
            continue
        left_scripts = _scripts(text[left_end])
        right_scripts = _scripts(text[right_start])
        if _latin_cyrillic_or_greek_junction(left_scripts, right_scripts):
            junctions.append(left_end)
    return junctions


def _letter_ranges_in_class(text: str, start: int, end: int) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    index = start
    if index < end and text[index] == "^":
        index += 1
    if index < end and text[index] == "]":
        index += 1
    while index + 2 < end:
        hyphen = index + 1
        range_end = index + 2
        if (
            _is_range_letter(text[index])
            and text[hyphen] == "-"
            and not _is_escaped(text, hyphen)
            and hyphen != start
            and hyphen != end - 1
            and _is_range_letter(text[range_end])
        ):
            ranges.append((index, range_end))
            index = range_end + 1
            continue
        if text[index] == "\\" and index + 1 < end:
            index += 2
            continue
        index += 1
    return ranges


def _latin_cyrillic_or_greek_junction(left: set[str], right: set[str]) -> bool:
    pair = left | right
    return "LATIN" in pair and bool({"CYRILLIC", "GREEK"} & pair) and left != right


def _is_range_letter(char: str) -> bool:
    return bool(_scripts(char))


def _is_escaped(text: str, index: int) -> bool:
    slashes = 0
    cursor = index - 1
    while cursor >= 0 and text[cursor] == "\\":
        slashes += 1
        cursor -= 1
    return slashes % 2 == 1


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


def _mostly_text(data: bytes) -> bool:
    if not data:
        return False
    printable = sum(32 <= byte < 127 or byte in {9, 10, 13} for byte in data)
    return printable / len(data) >= 0.85


def _b32(blob: str) -> bytes | None:
    padded = blob + ("=" * ((8 - len(blob) % 8) % 8))
    try:
        decoded = base64.b32decode(padded, casefold=True)
    except (binascii.Error, ValueError):
        return None
    if not decoded or len(decoded) > MAX_DECODE_BYTES:
        return None
    return decoded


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
