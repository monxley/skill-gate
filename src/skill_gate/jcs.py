"""RFC 8785 JSON Canonicalization Scheme (JCS) using only the stdlib."""

from __future__ import annotations

import math
from typing import Any


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of a JSON value."""
    return _serialize(value).encode("utf-8")


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _serialize_string(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return _serialize_number(value)
    if isinstance(value, float):
        return _serialize_number(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value, key=_utf16_sort_key):
            if not isinstance(key, str):
                raise TypeError("JCS object keys must be strings")
            items.append(_serialize_string(key) + ":" + _serialize(value[key]))
        return "{" + ",".join(items) + "}"
    raise TypeError(f"unsupported JCS type: {type(value)!r}")


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be")


def _serialize_string(value: str) -> str:
    out = ['"']
    for char in value:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif char == "\b":
            out.append("\\b")
        elif char == "\t":
            out.append("\\t")
        elif char == "\n":
            out.append("\\n")
        elif char == "\f":
            out.append("\\f")
        elif char == "\r":
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _serialize_number(value: int | float) -> str:
    if isinstance(value, bool):
        raise TypeError("boolean is not a JSON number")
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("JCS does not allow NaN or Infinity")
    if value == 0.0:
        return "0"
    # ES6 NumberToString via a round-trip that matches RFC 8785 for IEEE-754 values
    # that skill-gate emits (ints are handled above; lockfiles do not use floats).
    rendered = format(value, ".16g")
    if rendered == "-0":
        return "0"
    return rendered
