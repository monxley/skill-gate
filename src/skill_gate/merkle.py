"""Canonical-AST Merkle pinning. Hashes structure, not raw whitespace or comments."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

_MD_FENCE = re.compile(r"(?ms)^(?:```|~~~)[^\n]*\n.*?(?:^(?:```|~~~)[ \t]*$|\Z)")
_FRONTMATTER = re.compile(r"\A---\n.*?\n---\n", re.DOTALL)
_HEADING = re.compile(r"(?m)^#{1,6}[ \t].+$")
_JSON_SUFFIXES = {".json"}
_MD_SUFFIXES = {".md", ".markdown", ".rst"}
_PY_SUFFIXES = {".py", ".pyi"}
_SHELL_SUFFIXES = {".sh", ".bash", ".zsh"}
_SKIP_DIR_NAMES = {".git", "__pycache__"}
_SKIP_FILE_NAMES = {"skill.lock.json"}


@dataclass(frozen=True, slots=True)
class FileLeaf:
    path: str
    kind: str
    content_sha256: str
    leaf_sha256: str


@dataclass(frozen=True, slots=True)
class MerkleTree:
    root: str
    files: tuple[FileLeaf, ...]


class MerkleError(Exception):
    """Raised when a skill tree cannot be hashed."""


def normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root_from_leaves(leaves: list[str]) -> str:
    """RFC 6962 Merkle Tree Hash with 0x00/0x01 domain separation.

    Odd leaf counts split at the largest power of two strictly less than n.
    The last leaf is never duplicated, which closes CVE-2012-2459.
    """
    if not leaves:
        return sha256_hex(b"skill-gate-merkle-empty")
    nodes = [_rfc6962_leaf(leaf) for leaf in leaves]
    return _rfc6962_mth(nodes).hex()


def _rfc6962_leaf(leaf_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(leaf_hex)).digest()


def _rfc6962_mth(nodes: list[bytes]) -> bytes:
    count = len(nodes)
    if count == 1:
        return nodes[0]
    split = 1 << ((count - 1).bit_length() - 1)
    left = _rfc6962_mth(nodes[:split])
    right = _rfc6962_mth(nodes[split:])
    return hashlib.sha256(b"\x01" + left + right).digest()


def canonicalize_python(source: str) -> bytes:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, UnicodeError, RecursionError, MemoryError):
        return _canonical_text_blocks(source, kind="text")
    dumped = ast.dump(tree, annotate_fields=True, include_attributes=False)
    return dumped.encode("utf-8")


def canonicalize_json(text: str) -> bytes:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return _canonical_text_blocks(text, kind="text")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def canonicalize_markdown(text: str) -> bytes:
    return _canonical_text_blocks(text, kind="markdown")


def canonicalize_shell(text: str) -> bytes:
    return _canonical_text_blocks(text, kind="shell")


def canonicalize_file(rel: str, data: bytes) -> tuple[str, bytes]:
    suffix = Path(rel).suffix.lower()
    name = Path(rel).name
    text = _decode_text(data)
    if text is None:
        return "binary", data
    if suffix in _PY_SUFFIXES or _looks_like_python(text):
        return "python-ast", canonicalize_python(text)
    if suffix in _JSON_SUFFIXES or name.lower() == "skill.lock.json":
        return "json", canonicalize_json(text)
    if suffix in _MD_SUFFIXES or name.upper() == "SKILL.MD":
        return "markdown", canonicalize_markdown(text)
    if suffix in _SHELL_SUFFIXES or _looks_like_shell(text):
        return "shell", canonicalize_shell(text)
    return "text", _canonical_text_blocks(text, kind="text")


def hash_file_leaf(rel: str, data: bytes, *, kind: str | None = None) -> FileLeaf:
    if kind is None:
        kind, canonical = canonicalize_file(rel, data)
    else:
        canonical = data
    content = sha256_hex(canonical)
    leaf = sha256_hex(f"{rel}\0{kind}\0{content}".encode())
    return FileLeaf(path=rel, kind=kind, content_sha256=content, leaf_sha256=leaf)


def hash_symlink_leaf(rel: str, target: str) -> FileLeaf:
    payload = target.encode("utf-8", "surrogateescape")
    return hash_file_leaf(rel, payload, kind="symlink")


def build_merkle_tree(target: str | Path) -> MerkleTree:
    path = Path(target)
    if not path.exists():
        raise MerkleError(f"path does not exist: {path}")
    leaves: list[FileLeaf] = []
    if path.is_symlink():
        leaves.append(hash_symlink_leaf(path.name, os.readlink(path)))
    elif path.is_file():
        leaves.append(hash_file_leaf(path.name, path.read_bytes()))
    elif path.is_dir():
        leaves.extend(_walk_directory(path))
    else:
        raise MerkleError(f"unsupported path type: {path}")
    leaves.sort(key=lambda item: item.path)
    root = merkle_root_from_leaves([item.leaf_sha256 for item in leaves])
    return MerkleTree(root=root, files=tuple(leaves))


def _walk_directory(root: Path) -> list[FileLeaf]:
    leaves: list[FileLeaf] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in _SKIP_DIR_NAMES)
        current = Path(dirpath)
        for filename in sorted(filenames):
            if filename in _SKIP_FILE_NAMES:
                continue
            child = current / filename
            rel = child.relative_to(root).as_posix()
            if child.is_symlink():
                leaves.append(hash_symlink_leaf(rel, os.readlink(child)))
                continue
            try:
                mode = child.lstat().st_mode
            except OSError as exc:
                raise MerkleError(f"cannot stat {rel}: {exc}") from exc
            if not stat.S_ISREG(mode):
                continue
            try:
                data = child.read_bytes()
            except OSError as exc:
                raise MerkleError(f"cannot read {rel}: {exc}") from exc
            leaves.append(hash_file_leaf(rel, data))
    return leaves


def _canonical_text_blocks(text: str, *, kind: str) -> bytes:
    normalized = normalize_newlines(text)
    if kind == "markdown":
        blocks = _markdown_blocks(normalized)
    elif kind == "shell":
        blocks = _shell_blocks(normalized)
    else:
        blocks = _plain_blocks(normalized)
    rendered = "\n\x1e\n".join(blocks)
    return rendered.encode("utf-8")


def _markdown_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    cursor = 0
    frontmatter = _FRONTMATTER.match(text)
    if frontmatter:
        blocks.append(_normalize_block(frontmatter.group(0)))
        cursor = frontmatter.end()
    occupied: list[tuple[int, int]] = []
    for match in _MD_FENCE.finditer(text, cursor):
        occupied.append((match.start(), match.end()))
    for match in _HEADING.finditer(text, cursor):
        if any(start <= match.start() < end for start, end in occupied):
            continue
        occupied.append((match.start(), match.end()))
    occupied.sort()
    pos = cursor
    for start, end in occupied:
        if start > pos:
            blocks.extend(_plain_blocks(text[pos:start]))
        blocks.append(_normalize_block(text[start:end]))
        pos = end
    if pos < len(text):
        blocks.extend(_plain_blocks(text[pos:]))
    return [block for block in blocks if block]


def _shell_blocks(text: str) -> list[str]:
    chunks = re.split(r"\n{2,}", text)
    return [_normalize_block(chunk) for chunk in chunks if _normalize_block(chunk)]


def _plain_blocks(text: str) -> list[str]:
    chunks = re.split(r"\n{2,}", text)
    return [_normalize_block(chunk) for chunk in chunks if _normalize_block(chunk)]


def _normalize_block(block: str) -> str:
    lines = [line.rstrip() for line in normalize_newlines(block).split("\n")]
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines)


def _decode_text(data: bytes) -> str | None:
    if b"\0" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None


def _looks_like_python(text: str) -> bool:
    first = text.lstrip()[:80].lower()
    return first.startswith("#!") and "python" in first


def _looks_like_shell(text: str) -> bool:
    first = text.lstrip()[:80].lower()
    return first.startswith("#!") and any(token in first for token in ("bash", "zsh", "/sh"))
