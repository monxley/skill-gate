"""RFC 8032 Ed25519 sign/verify using only hashlib. Never loads third-party crypto."""

from __future__ import annotations

import hashlib

# Curve25519 / Ed25519 parameters (RFC 8032).
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = None  # filled after _xrecover is defined


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _sha512_int(data: bytes) -> int:
    return int.from_bytes(_sha512(data), "little")


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENT = (0, 1, 1, 0)


def _edwards_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENT
    current = point
    value = scalar
    while value > 0:
        if value & 1:
            result = _edwards_add(result, current)
        current = _edwards_add(current, current)
        value >>= 1
    return result


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = point
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _xrecover(y)
    if x & 1 != sign:
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return (x, y, 1, (x * y) % _P)


def _clamp_scalar(digest: bytes) -> int:
    scalar = bytearray(digest[:32])
    scalar[0] &= 248
    scalar[31] &= 63
    scalar[31] |= 64
    return int.from_bytes(scalar, "little")


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = _sha512(seed)
    return _encode_point(_scalarmult(_B, _clamp_scalar(digest)))


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = _sha512(seed)
    scalar = _clamp_scalar(digest)
    public = _encode_point(_scalarmult(_B, scalar))
    nonce = _sha512_int(digest[32:] + message) % _L
    encoded_r = _encode_point(_scalarmult(_B, nonce))
    challenge = _sha512_int(encoded_r + public + message) % _L
    s = (nonce + challenge * scalar) % _L
    return encoded_r + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    encoded_r = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    point_a = _decode_point(public)
    point_r = _decode_point(encoded_r)
    if point_a is None or point_r is None:
        return False
    challenge = _sha512_int(encoded_r + public + message) % _L
    left = _scalarmult(_B, s)
    right = _edwards_add(point_r, _scalarmult(point_a, challenge))
    return _encode_point(left) == _encode_point(right)


def parse_seed(raw: str | bytes) -> bytes:
    """Accept a 32-byte seed as raw bytes, hex, or UTF-8 hex text."""
    if isinstance(raw, bytes):
        if len(raw) == 32:
            return raw
        text = raw.decode("ascii", "strict").strip()
    else:
        text = raw.strip()
        if len(text) == 32 and not all(ch in "0123456789abcdefABCDEF" for ch in text):
            encoded = text.encode("utf-8")
            if len(encoded) == 32:
                return encoded
    try:
        seed = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError("Ed25519 key must be 32 raw bytes or 64 hex characters") from exc
    if len(seed) != 32:
        raise ValueError("Ed25519 key must be 32 raw bytes or 64 hex characters")
    return seed
