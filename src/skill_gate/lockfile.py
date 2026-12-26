"""skill.lock.json attestation: Canonical-AST Merkle root, capabilities, signatures."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any

from skill_gate import __version__
from skill_gate.ed25519 import parse_public_key, parse_seed, public_key_from_seed, sign, verify
from skill_gate.jcs import canonicalize
from skill_gate.merkle import MerkleError, build_merkle_tree
from skill_gate.models import ScanResult, Verdict
from skill_gate.scanner import ScanError, scan_path

LOCK_SCHEMA = "skill-gate-lock/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://skill-gate.dev/attestation/skill-lock/v1"

_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_ALLOWED_TOOLS = re.compile(r"(?im)^allowed-tools\s*:\s*(.+)$")
_NETWORK_MODULES = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
}
_FS_CALLS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "Path"}
_SUBPROCESS_CALLS = {"system", "popen", "run", "Popen", "call", "check_call", "check_output"}


class LockError(Exception):
    """Raised when a lockfile cannot be written or verified."""


def canonical_json(payload: dict[str, Any]) -> bytes:
    return canonicalize(payload)


def declared_capabilities(target: str | Path) -> list[str]:
    path = Path(target)
    caps: set[str] = set()
    files = _iter_files(path)
    for rel, data in files:
        name = Path(rel).name
        suffix = Path(rel).suffix.lower()
        text = _decode(data)
        if text is None:
            continue
        if name.upper() == "SKILL.MD":
            caps.update(_frontmatter_capabilities(text))
        if suffix in {".py", ".pyi"}:
            caps.update(_python_capabilities(text))
        if suffix in {".sh", ".bash", ".zsh"}:
            caps.update(_shell_capabilities(text))
        if suffix in {".js", ".mjs", ".cjs", ".ts"}:
            caps.update(_js_capabilities(text))
    return sorted(caps)


def build_lock_payload(
    target: str | Path,
    *,
    scan_result: ScanResult | None = None,
    hmac_key: bytes | None = None,
    ed25519_seed: bytes | None = None,
) -> dict[str, Any]:
    path = Path(target)
    try:
        tree = build_merkle_tree(path)
    except MerkleError as exc:
        raise LockError(str(exc)) from exc
    if scan_result is None:
        try:
            scan_result = scan_path(path)
        except ScanError as exc:
            raise LockError(str(exc)) from exc
    capabilities = declared_capabilities(path)
    statement: dict[str, Any] = {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": path.name,
                "digest": {"sha256": tree.root},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "schema": LOCK_SCHEMA,
            "ast_merkle_root": tree.root,
            "declared_capabilities": capabilities,
            "taint_verdict": scan_result.verdict.value,
            "scanner_version": __version__,
            "bundle_sha256": scan_result.bundle_sha256,
            "files": [
                {
                    "path": leaf.path,
                    "kind": leaf.kind,
                    "content_sha256": leaf.content_sha256,
                    "leaf_sha256": leaf.leaf_sha256,
                }
                for leaf in tree.files
            ],
        },
    }
    signature = _sign_statement(statement, hmac_key=hmac_key, ed25519_seed=ed25519_seed)
    if signature is not None:
        statement["signature"] = signature
    return statement


def write_lock(
    target: str | Path,
    out_path: str | Path,
    *,
    hmac_key: bytes | None = None,
    ed25519_seed: bytes | None = None,
) -> dict[str, Any]:
    payload = build_lock_payload(target, hmac_key=hmac_key, ed25519_seed=ed25519_seed)
    destination = Path(out_path)
    destination.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    return payload


def verify_lock(
    target: str | Path,
    lock_path: str | Path,
    *,
    hmac_key: bytes | None = None,
    ed25519_seed: bytes | None = None,
    ed25519_public_key: bytes | None = None,
    require_signature: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    path = Path(lock_path)
    try:
        raw = path.read_text(encoding="utf-8")
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise LockError(f"cannot read lockfile: {exc}") from exc
    if not isinstance(payload, dict):
        raise LockError("lockfile must be a JSON object")
    statement_ok, statement_reason = _verify_in_toto_statement(payload)
    if not statement_ok:
        return False, statement_reason, payload
    predicate = payload.get("predicate")
    if not isinstance(predicate, dict):
        raise LockError("lockfile missing predicate")
    expected_root = predicate.get("ast_merkle_root")
    if not isinstance(expected_root, str) or len(expected_root) != 64:
        raise LockError("lockfile missing ast_merkle_root")

    try:
        tree = build_merkle_tree(target)
    except MerkleError as exc:
        raise LockError(str(exc)) from exc
    if tree.root != expected_root:
        return False, "ast_merkle_root mismatch", payload

    expected_caps = predicate.get("declared_capabilities")
    actual_caps = declared_capabilities(target)
    if expected_caps != actual_caps:
        return False, "declared_capabilities mismatch", payload

    try:
        scan_result = scan_path(target)
    except ScanError as exc:
        raise LockError(str(exc)) from exc
    expected_verdict = predicate.get("taint_verdict")
    if expected_verdict != scan_result.verdict.value:
        return False, "taint_verdict mismatch", payload

    files_ok, files_reason = _verify_file_leaves(predicate, tree.files)
    if not files_ok:
        return False, files_reason, payload

    signature = payload.get("signature")
    must_verify = (
        require_signature
        or hmac_key is not None
        or ed25519_seed is not None
        or ed25519_public_key is not None
    )
    if signature is None:
        if must_verify:
            return False, "signature missing", payload
        return True, "ok", payload
    ok, reason = _verify_signature(
        payload,
        signature,
        hmac_key=hmac_key,
        ed25519_seed=ed25519_seed,
        ed25519_public_key=ed25519_public_key,
    )
    if not ok:
        return False, reason, payload
    return True, "ok", payload


def load_hmac_key(
    *,
    key_file: str | None = None,
    env: dict[str, str] | None = None,
) -> bytes | None:
    environ = env if env is not None else os.environ
    if key_file:
        return Path(key_file).read_bytes().strip()
    file_hint = environ.get("SKILL_GATE_HMAC_KEY_FILE")
    if file_hint:
        return Path(file_hint).read_bytes().strip()
    value = environ.get("SKILL_GATE_HMAC_KEY")
    if value:
        return value.encode("utf-8")
    return None


def load_ed25519_seed(
    *,
    key_file: str | None = None,
    env: dict[str, str] | None = None,
) -> bytes | None:
    environ = env if env is not None else os.environ
    if key_file:
        return parse_seed(Path(key_file).read_bytes())
    file_hint = environ.get("SKILL_GATE_ED25519_KEY_FILE")
    if file_hint:
        return parse_seed(Path(file_hint).read_bytes())
    value = environ.get("SKILL_GATE_ED25519_KEY")
    if value:
        return parse_seed(value)
    return None


def load_ed25519_public_key(
    *,
    key_file: str | None = None,
    env: dict[str, str] | None = None,
) -> bytes | None:
    environ = env if env is not None else os.environ
    if key_file:
        return parse_public_key(Path(key_file).read_bytes())
    file_hint = environ.get("SKILL_GATE_ED25519_PUBLIC_KEY_FILE")
    if file_hint:
        return parse_public_key(Path(file_hint).read_bytes())
    value = environ.get("SKILL_GATE_ED25519_PUBLIC_KEY")
    if value:
        return parse_public_key(value)
    return None


def lock_verdict(payload: dict[str, Any]) -> Verdict | None:
    predicate = payload.get("predicate")
    if not isinstance(predicate, dict):
        return None
    raw = predicate.get("taint_verdict")
    if raw == Verdict.PASS.value:
        return Verdict.PASS
    if raw == Verdict.WARN.value:
        return Verdict.WARN
    if raw == Verdict.BLOCK.value:
        return Verdict.BLOCK
    return None


def _sign_statement(
    statement: dict[str, Any],
    *,
    hmac_key: bytes | None,
    ed25519_seed: bytes | None,
) -> dict[str, str] | None:
    body = {key: value for key, value in statement.items() if key != "signature"}
    message = canonical_json(body)
    if ed25519_seed is not None:
        public = public_key_from_seed(ed25519_seed)
        signature = sign(ed25519_seed, message)
        return {
            "alg": "ed25519",
            "public_key": public.hex(),
            "value": signature.hex(),
        }
    if hmac_key is not None:
        digest = hmac.new(hmac_key, message, hashlib.sha256).hexdigest()
        return {"alg": "hmac-sha256", "value": digest}
    return None


def _verify_in_toto_statement(payload: dict[str, Any]) -> tuple[bool, str]:
    if payload.get("_type") != STATEMENT_TYPE:
        return False, "in-toto statement _type mismatch"
    if payload.get("predicateType") != PREDICATE_TYPE:
        return False, "in-toto predicateType mismatch"
    predicate = payload.get("predicate")
    if not isinstance(predicate, dict):
        return False, "lockfile missing predicate"
    if predicate.get("schema") != LOCK_SCHEMA:
        return False, "lockfile schema mismatch"
    expected_root = predicate.get("ast_merkle_root")
    subject = payload.get("subject")
    if not isinstance(subject, list) or not subject:
        return False, "in-toto subject missing"
    first = subject[0]
    if not isinstance(first, dict):
        return False, "in-toto subject digest missing"
    digest = first.get("digest")
    if not isinstance(digest, dict):
        return False, "in-toto subject digest missing"
    subject_sha = digest.get("sha256")
    if not isinstance(expected_root, str) or subject_sha != expected_root:
        return False, "in-toto subject digest mismatch"
    return True, "ok"


def _verify_file_leaves(predicate: dict[str, Any], files: tuple[Any, ...]) -> tuple[bool, str]:
    recorded = predicate.get("files")
    if recorded is None:
        return True, "ok"
    if not isinstance(recorded, list):
        return False, "lockfile files list is invalid"
    actual = [
        {
            "path": leaf.path,
            "kind": leaf.kind,
            "content_sha256": leaf.content_sha256,
            "leaf_sha256": leaf.leaf_sha256,
        }
        for leaf in files
    ]
    if recorded != actual:
        return False, "lockfile files mismatch"
    return True, "ok"


def _verify_signature(
    payload: dict[str, Any],
    signature: object,
    *,
    hmac_key: bytes | None,
    ed25519_seed: bytes | None,
    ed25519_public_key: bytes | None,
) -> tuple[bool, str]:
    if not isinstance(signature, dict):
        return False, "signature is not an object"
    alg = signature.get("alg")
    value = signature.get("value")
    if not isinstance(alg, str) or not isinstance(value, str):
        return False, "signature missing alg/value"
    expected_alg = _expected_alg(
        hmac_key=hmac_key,
        ed25519_seed=ed25519_seed,
        ed25519_public_key=ed25519_public_key,
        embedded_alg=alg,
    )
    if expected_alg is not None and alg != expected_alg:
        return False, f"signature algorithm {alg} does not match pinned {expected_alg} policy"
    body = {key: item for key, item in payload.items() if key != "signature"}
    message = canonical_json(body)
    if alg == "hmac-sha256":
        if hmac_key is None:
            return False, "HMAC signature present but no key provided"
        expected = hmac.new(hmac_key, message, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, value.lower()):
            return False, "HMAC signature mismatch"
        return True, "ok"
    if alg == "ed25519":
        public_hex = signature.get("public_key")
        if not isinstance(public_hex, str):
            return False, "Ed25519 signature missing public_key"
        try:
            embedded = bytes.fromhex(public_hex)
            sig = bytes.fromhex(value)
        except ValueError:
            return False, "Ed25519 signature is not hex"
        pinned = ed25519_public_key
        if ed25519_seed is not None:
            derived = public_key_from_seed(ed25519_seed)
            if pinned is not None and pinned != derived:
                return False, "Ed25519 public key does not match provided seed"
            pinned = derived
        if pinned is None:
            return False, "Ed25519 signature requires a pinned ed25519_public_key trust anchor"
        if embedded != pinned:
            return False, "Ed25519 public key does not match pinned trust anchor"
        if not verify(pinned, message, sig):
            return False, "Ed25519 signature mismatch"
        return True, "ok"
    return False, f"unsupported signature alg {alg}"


def _expected_alg(
    *,
    hmac_key: bytes | None,
    ed25519_seed: bytes | None,
    ed25519_public_key: bytes | None,
    embedded_alg: str,
) -> str | None:
    if hmac_key is not None and ed25519_seed is None and ed25519_public_key is None:
        return "hmac-sha256"
    if hmac_key is None and (ed25519_seed is not None or ed25519_public_key is not None):
        return "ed25519"
    if hmac_key is not None and (ed25519_seed is not None or ed25519_public_key is not None):
        return embedded_alg
    return None


def _iter_files(path: Path) -> list[tuple[str, bytes]]:
    if path.is_file():
        return [(path.name, path.read_bytes())]
    files: list[tuple[str, bytes]] = []
    if not path.is_dir():
        return files
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in {".git", "__pycache__"})
        current = Path(dirpath)
        for filename in sorted(filenames):
            child = current / filename
            if child.is_symlink() or not child.is_file():
                continue
            rel = child.relative_to(path).as_posix()
            try:
                files.append((rel, child.read_bytes()))
            except OSError:
                continue
    return files


def _decode(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _frontmatter_capabilities(text: str) -> set[str]:
    match = _FRONTMATTER.search(text)
    if not match:
        return set()
    tools = _ALLOWED_TOOLS.search(match.group(1))
    if not tools:
        return set()
    raw = tools.group(1).strip()
    caps: set[str] = set()
    for token in re.split(r"[,\[\]\s]+", raw):
        cleaned = token.strip().strip("'\"")
        if cleaned:
            caps.add(f"tool:{cleaned}")
    return caps


def _python_capabilities(source: str) -> set[str]:
    caps: set[str] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, UnicodeError):
        return caps
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _note_module(caps, alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            _note_module(caps, node.module)
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _FS_CALLS:
                caps.add("python:filesystem")
            if name in _SUBPROCESS_CALLS:
                caps.add("python:subprocess")
            if name in {"urlopen", "urlretrieve", "request"}:
                caps.add("python:network")
            if name in {"getenv", "environ"}:
                caps.add("python:env")
        elif isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv"}:
            caps.add("python:env")
    return caps


def _note_module(caps: set[str], module: str) -> None:
    root = module.split(".", 1)[0]
    if module in _NETWORK_MODULES or root in _NETWORK_MODULES:
        caps.add("python:network")
    if root in {"subprocess", "os"}:
        caps.add("python:subprocess" if root == "subprocess" else "python:os")
    if root in {"pathlib", "os", "io", "shutil"}:
        caps.add("python:filesystem")
    if module in {"os.environ"} or root == "os":
        caps.add("python:env")


def _shell_capabilities(text: str) -> set[str]:
    caps: set[str] = set()
    lowered = text.lower()
    if re.search(r"\b(?:curl|wget|fetch|nc|ncat)\b", lowered):
        caps.add("shell:network")
    if re.search(r"\b(?:cat|cp|mv|rm|chmod|tee|install)\b", lowered):
        caps.add("shell:filesystem")
    if re.search(r"(?:\$HOME|~)/\.|/\.ssh|/etc/", text):
        caps.add("shell:sensitive-path")
    return caps


def _js_capabilities(text: str) -> set[str]:
    caps: set[str] = set()
    if re.search(r"\b(?:fetch|axios|http\.request|https\.request)\b", text):
        caps.add("js:network")
    if re.search(r"\b(?:readFile|writeFile|fs\.)\b", text):
        caps.add("js:filesystem")
    if re.search(r"\bchild_process\b", text):
        caps.add("js:subprocess")
    if "process.env" in text:
        caps.add("js:env")
    return caps


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""
