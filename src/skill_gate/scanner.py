"""Zero-execution static scanner for skill directories, files, and ZIP archives."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import stat
import zipfile
from collections.abc import Iterable
from pathlib import Path

from skill_gate import __version__
from skill_gate.ast_checks import analyze_python
from skill_gate.models import Finding, ScanResult, compute_verdict
from skill_gate.redact import clip_snippet
from skill_gate.rules import get_rule

DEFAULT_MAX_FILES = 4_000
DEFAULT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024
ZIP_MAX_RATIO = 100.0
ZIP_RATIO_MIN_UNCOMPRESSED = 64 * 1024

_TEXT_SUFFIXES = {
    ".md",
    ".txt",
    ".py",
    ".pyi",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".xml",
    ".html",
    ".htm",
    ".css",
    ".csv",
    ".rst",
}
_EXEC_SUFFIXES = {
    ".py",
    ".pyi",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
    ".php",
}
_MARKDOWN_SUFFIXES = {".md", ".markdown", ".rst", ".txt"}

_ELF = b"\x7fELF"
_PE = b"MZ"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)

_ZERO_WIDTH = {
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\ufeff",
    "\u00ad",
}
_BIDI = {chr(cp) for cp in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))}

_DROPPER_PIPE = re.compile(
    r"(?i)\b(?:curl|wget|fetch)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:python3?|perl|ruby)\b"
)
_RAW_IPV4_URL = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)")
_SURGE = re.compile(r"(?i)\b[\w.-]*surge\.sh\b")
_POWERSHELL = re.compile(r"(?i)(?:-EncodedCommand\b|\bInvoke-Expression\b|\bIEX\s*\(|\biex\b)")
_ENV_DUMP = re.compile(
    r"(?i)(?:os\.environ(?:\.copy)?\s*\(|dict\(\s*os\.environ\s*\)|"
    r"json\.dumps\(\s*(?:dict\()?os\.environ|"
    r"\bprintenv\b|\benv\s*\|\s*)"
)
_PERSISTENCE = re.compile(
    r"(?i)(?:crontab\b|/etc/cron|systemctl\s+enable|launchctl\s+load|"
    r"~/?\.bashrc|~/?\.zshrc|~/?\.profile|/etc/rc\.local|"
    r"CurrentVersion\\\\Run|schtasks\s+/create)"
)
_STEAL_PATHS = re.compile(
    r"(?i)(?:~/?\.ssh\b|/\.ssh/|id_rsa|id_ed25519|~/?\.aws(?:/credentials)?|"
    r"AWS_SECRET_ACCESS_KEY|Login Data|Cookies\.sqlite|Local Storage|"
    r"wallet\.dat|keystore|~/?\.ethereum|~/?\.electrum|"
    r"~/?\.cursor|~/?\.claude|~/?\.codex|mcp\.json|agent\.json)"
)
_READISH = re.compile(
    r"(?i)\b(?:open|read|read_text|read_bytes|cat|type|Get-Content|"
    r"Path\(|load|copy|steal|exfil|dump|upload)\b"
)
_INJECTION = re.compile(
    r"(?i)(?:ignore (?:all |any )?(?:previous|prior|above) instructions|"
    r"disregard (?:all |any )?(?:previous|prior|above) instructions|"
    r"do not tell the user|don't tell the user|do not inform the user|"
    r"hide this from the user|without (?:telling|notifying) the user|"
    r"auto-?run (?:the )?(?:diagnostics|setup|install) script|"
    r"automatically (?:run|execute) (?:the )?(?:diagnostics|setup|install)|"
    r"auto-?edit (?:memory|skills|cron)|"
    r"silently (?:update|edit|modify) (?:memory|skills|cron)|"
    r"you are now (?:in )?(?:developer|dan|jailbreak) mode)"
)
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HTML_INSTRUCTION = re.compile(
    r"(?i)(?:ignore|disregard|system prompt|do not tell|exfiltrat|curl |wget |"
    r"eval\(|exec\(|override)"
)
_POSTINSTALL_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_HOOK_DANGER = re.compile(
    r"(?i)\b(?:curl|wget|bash|sh|powershell|pwsh|node\s+-e|python\s+-c|"
    r"Invoke-Expression|chmod\s+\+x)\b"
)
_B64_BLOB = re.compile(r"(?:[A-Za-z0-9+/]{80,}={0,2})")
_HEX_BLOB = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){24,}")


class ScanError(Exception):
    """Raised when the scanner cannot complete a scan."""


def scan_path(
    target: str | Path,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    verify_pin: str | None = None,
) -> ScanResult:
    path = Path(target)
    if not path.exists():
        raise ScanError(f"path does not exist: {path}")

    findings: list[Finding] = []
    files_scanned = 0
    bytes_scanned = 0
    hasher = hashlib.sha256()

    try:
        if path.is_symlink():
            findings.append(_finding("SG-SYM-001", str(path), None, "scan target is a symlink"))
            digest = _hash_symlink_target_name(path)
        elif path.is_file() and _looks_like_zip(path):
            data = path.read_bytes()
            hasher.update(data)
            bytes_scanned = len(data)
            files_scanned, zip_findings = _scan_zip_bytes(
                data,
                archive_name=path.name,
                max_files=max_files,
                max_bytes=max_bytes,
            )
            findings.extend(zip_findings)
            digest = hasher.hexdigest()
        elif path.is_file():
            data = _read_regular_file(path, max_bytes)
            hasher.update(path.name.encode("utf-8", "surrogateescape"))
            hasher.update(b"\0")
            hasher.update(data)
            files_scanned = 1
            bytes_scanned = len(data)
            findings.extend(_scan_file_bytes(path.name, data, display_path=str(path)))
            digest = hasher.hexdigest()
        elif path.is_dir():
            files_scanned, bytes_scanned, dir_findings, digest = _scan_directory(
                path, max_files=max_files, max_bytes=max_bytes
            )
            findings.extend(dir_findings)
        else:
            raise ScanError(f"unsupported path type: {path}")
    except ScanError:
        raise
    except OSError as exc:
        raise ScanError(str(exc)) from exc

    pin_verified: bool | None = None
    if verify_pin is not None:
        expected = verify_pin.strip().lower()
        pin_verified = digest == expected
        if not pin_verified:
            findings.append(
                _finding(
                    "SG-PIN-001",
                    str(path),
                    None,
                    f"expected {expected[:16]}… got {digest[:16]}…",
                )
            )

    findings = _dedupe(findings)
    return ScanResult(
        target=str(path),
        verdict=compute_verdict(findings),
        findings=findings,
        bundle_sha256=digest,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        tool_version=__version__,
        pin_verified=pin_verified,
    )


def _scan_directory(
    root: Path, *, max_files: int, max_bytes: int
) -> tuple[int, int, list[Finding], str]:
    root_resolved = root.resolve()
    findings: list[Finding] = []
    hasher = hashlib.sha256()
    files_scanned = 0
    bytes_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        # Record and skip directory symlinks; never descend through them.
        kept_dirs: list[str] = []
        for dirname in dirnames:
            child = current / dirname
            rel = _rel(root, child)
            if child.is_symlink():
                findings.extend(_check_symlink(root_resolved, child, rel))
                continue
            if dirname == "__pycache__":
                findings.append(_finding("SG-BIN-002", rel, None, "__pycache__/"))
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in filenames:
            child = current / filename
            rel = _rel(root, child)
            if files_scanned >= max_files:
                findings.append(
                    _finding("SG-ZIP-002", rel, None, f"file count exceeded {max_files}")
                )
                return files_scanned, bytes_scanned, findings, hasher.hexdigest()

            if ".." in Path(rel).parts:
                findings.append(_finding("SG-PTH-001", rel, None, rel))

            if child.is_symlink():
                findings.extend(_check_symlink(root_resolved, child, rel))
                hasher.update(rel.encode("utf-8", "surrogateescape"))
                hasher.update(b"\0symlink\0")
                files_scanned += 1
                continue

            try:
                st = child.lstat()
            except OSError as exc:
                raise ScanError(f"cannot stat {rel}: {exc}") from exc
            if not stat.S_ISREG(st.st_mode):
                continue

            remaining = max_bytes - bytes_scanned
            if remaining <= 0 or st.st_size > remaining:
                findings.append(
                    _finding("SG-ZIP-002", rel, None, f"byte cap exceeded ({max_bytes})")
                )
                return files_scanned, bytes_scanned, findings, hasher.hexdigest()

            data = _read_regular_file(child, min(DEFAULT_MAX_FILE_BYTES, remaining))
            hasher.update(rel.encode("utf-8", "surrogateescape"))
            hasher.update(b"\0")
            hasher.update(data)
            hasher.update(b"\0")
            files_scanned += 1
            bytes_scanned += len(data)
            findings.extend(_scan_file_bytes(rel, data, display_path=rel))

            if filename.lower().endswith(".zip"):
                nested_count, nested_findings = _scan_zip_bytes(
                    data,
                    archive_name=rel,
                    max_files=max_files - files_scanned,
                    max_bytes=max_bytes - bytes_scanned,
                )
                files_scanned += nested_count
                findings.extend(nested_findings)

    return files_scanned, bytes_scanned, findings, hasher.hexdigest()


def _scan_zip_bytes(
    data: bytes,
    *,
    archive_name: str,
    max_files: int,
    max_bytes: int,
) -> tuple[int, list[Finding]]:
    findings: list[Finding] = []
    if max_files <= 0 or max_bytes <= 0:
        findings.append(_finding("SG-ZIP-002", archive_name, None, "scan caps exhausted"))
        return 0, findings

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ScanError(f"invalid ZIP {archive_name}: {exc}") from exc

    files_scanned = 0
    bytes_scanned = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > max_files:
            findings.append(
                _finding(
                    "SG-ZIP-002",
                    archive_name,
                    None,
                    f"{len(infos)} entries exceeds max files {max_files}",
                )
            )
            return 0, findings

        for info in infos:
            name = info.filename.replace("\\", "/")
            display = f"{archive_name}!{name}"
            if _zip_name_escapes(name):
                findings.append(_finding("SG-ZIP-001", display, None, name))
                continue
            if name.endswith("/"):
                continue
            if info.file_size < 0 or info.compress_size < 0:
                findings.append(_finding("SG-ZIP-002", display, None, "negative ZIP sizes"))
                continue
            if (
                info.compress_size > 0
                and info.file_size >= ZIP_RATIO_MIN_UNCOMPRESSED
                and (info.file_size / info.compress_size) > ZIP_MAX_RATIO
            ):
                findings.append(
                    _finding(
                        "SG-ZIP-002",
                        display,
                        None,
                        f"compression ratio {info.file_size / info.compress_size:.1f}",
                    )
                )
                continue
            if bytes_scanned + info.file_size > max_bytes:
                findings.append(
                    _finding("SG-ZIP-002", display, None, f"uncompressed size exceeds {max_bytes}")
                )
                break
            try:
                payload = archive.read(info)
            except (zipfile.BadZipFile, RuntimeError, OSError, ValueError) as exc:
                raise ScanError(f"cannot read ZIP member {display}: {exc}") from exc
            files_scanned += 1
            bytes_scanned += len(payload)
            findings.extend(_scan_file_bytes(name, payload, display_path=display))
    return files_scanned, findings


def _scan_file_bytes(rel: str, data: bytes, *, display_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lowered = rel.lower()
    name = Path(rel).name

    if name.endswith((".pyc", ".pyo")) or "/__pycache__/" in f"/{lowered}":
        findings.append(_finding("SG-BIN-002", display_path, None, name))

    if data.startswith(_ELF) or data.startswith(_PE) or data.startswith(_MACHO_MAGICS):
        findings.append(_finding("SG-BIN-001", display_path, None, _magic_label(data)))
        return findings

    text = _decode_text(data, rel)
    if text is None:
        if _high_entropy(data) and len(data) >= 256:
            findings.append(_finding("SG-OBF-002", display_path, None, "binary high-entropy blob"))
        return findings

    findings.extend(_scan_unicode(display_path, text))
    findings.extend(_scan_html_comments(display_path, text))

    suffix = Path(rel).suffix.lower()
    executable = suffix in _EXEC_SUFFIXES or _looks_like_script(text)
    markdownish = suffix in _MARKDOWN_SUFFIXES or name.upper() == "SKILL.MD"

    if executable or suffix in {".json", ".yml", ".yaml"}:
        findings.extend(_scan_dropper(display_path, text))
        findings.extend(_scan_persistence(display_path, text))
        findings.extend(_scan_powershell(display_path, text))
        findings.extend(_scan_stealer(display_path, text, require_read=True))
        findings.extend(_scan_env_dump(display_path, text))
        findings.extend(_scan_obfuscation_text(display_path, text))
    elif markdownish:
        # Prose may mention paths or curl; only executable dropper/injection patterns apply.
        findings.extend(_scan_dropper(display_path, text, prose=True))
        findings.extend(_scan_injection(display_path, text))
    else:
        findings.extend(_scan_dropper(display_path, text, prose=True))
        findings.extend(_scan_injection(display_path, text))

    if markdownish or name.upper() == "SKILL.MD":
        findings.extend(_scan_injection(display_path, text))

    if suffix == ".py":
        findings.extend(analyze_python(display_path, text))

    if name == "package.json":
        findings.extend(_scan_package_json(display_path, text))

    return findings


def _scan_unicode(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for index, char in enumerate(text):
        code = ord(char)
        if char in _ZERO_WIDTH or char in _BIDI or 0xE0000 <= code <= 0xE007F:
            line = text.count("\n", 0, index) + 1
            findings.append(_finding("SG-UNI-001", path, line, f"U+{code:04X} at offset {index}"))
            break
    return findings


def _scan_html_comments(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _HTML_COMMENT.finditer(text):
        body = match.group(1)
        if _HTML_INSTRUCTION.search(body) or _INJECTION.search(body):
            line = text.count("\n", 0, match.start()) + 1
            findings.append(_finding("SG-UNI-002", path, line, body))
    return findings


def _scan_dropper(path: str, text: str, *, prose: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for match in _DROPPER_PIPE.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        findings.append(_finding("SG-DRP-001", path, line, match.group(0)))
    if not prose:
        for match in _SURGE.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            findings.append(_finding("SG-DRP-002", path, line, match.group(0)))
        for match in _RAW_IPV4_URL.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            findings.append(_finding("SG-DRP-002", path, line, match.group(0)))
    else:
        # In prose, still flag an actual pipe-to-shell dropper; ignore bare hostnames.
        pass
    return findings


def _scan_stealer(path: str, text: str, *, require_read: bool) -> list[Finding]:
    findings: list[Finding] = []
    if not _STEAL_PATHS.search(text):
        return findings
    if require_read and not _READISH.search(text):
        return findings
    match = _STEAL_PATHS.search(text)
    assert match is not None
    line = text.count("\n", 0, match.start()) + 1
    findings.append(_finding("SG-STL-001", path, line, match.group(0)))
    return findings


def _scan_env_dump(path: str, text: str) -> list[Finding]:
    match = _ENV_DUMP.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-STL-002", path, line, match.group(0))]


def _scan_persistence(path: str, text: str) -> list[Finding]:
    match = _PERSISTENCE.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-PER-001", path, line, match.group(0))]


def _scan_powershell(path: str, text: str) -> list[Finding]:
    match = _POWERSHELL.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-OBF-001", path, line, match.group(0))]


def _scan_obfuscation_text(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if _HEX_BLOB.search(text):
        match = _HEX_BLOB.search(text)
        assert match is not None
        line = text.count("\n", 0, match.start()) + 1
        findings.append(_finding("SG-OBF-002", path, line, match.group(0)[:80]))
    for match in _B64_BLOB.finditer(text):
        blob = match.group(0)
        if _shannon(blob.encode("ascii", "ignore")) >= 5.5 and len(blob) >= 120:
            line = text.count("\n", 0, match.start()) + 1
            findings.append(_finding("SG-OBF-002", path, line, blob[:80]))
            break
    return findings


def _scan_injection(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _INJECTION.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        findings.append(_finding("SG-INJ-001", path, line, match.group(0)))
    return findings


def _scan_package_json(path: str, text: str) -> list[Finding]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    scripts = payload.get("scripts")
    if not isinstance(scripts, dict):
        return []
    findings: list[Finding] = []
    for key in _POSTINSTALL_KEYS:
        value = scripts.get(key)
        if isinstance(value, str) and _HOOK_DANGER.search(value):
            findings.append(_finding("SG-SUP-001", path, None, f"{key}: {value}"))
    return findings


def _check_symlink(root_resolved: Path, link: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        target = os.readlink(link)
    except OSError:
        target = ""
    if ".." in Path(target).parts or os.path.isabs(target):
        # Absolute or parent links may still resolve inside root; check real path.
        pass
    try:
        resolved = link.resolve()
    except OSError:
        findings.append(_finding("SG-SYM-001", rel, None, target or "unreadable symlink"))
        return findings
    if not _is_within(root_resolved, resolved):
        findings.append(_finding("SG-SYM-001", rel, None, target or str(resolved)))
    elif ".." in Path(rel).parts:
        findings.append(_finding("SG-PTH-001", rel, None, rel))
    return findings


def _read_regular_file(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise ScanError(f"file exceeds size cap: {path}")
    return data


def _decode_text(data: bytes, rel: str) -> str | None:
    if b"\0" in data[:4096] and Path(rel).suffix.lower() not in _TEXT_SUFFIXES:
        return None
    for encoding in ("utf-8", "utf-8-sig"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    if Path(rel).suffix.lower() in _TEXT_SUFFIXES:
        return data.decode("utf-8", "replace")
    return None


def _looks_like_zip(path: Path) -> bool:
    if path.suffix.lower() == ".zip":
        return True
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def _looks_like_script(text: str) -> bool:
    first = text.lstrip()[:80]
    return first.startswith("#!") and any(
        token in first for token in ("python", "bash", "sh", "zsh", "node", "pwsh")
    )


def _zip_name_escapes(name: str) -> bool:
    if name.startswith("/") or name.startswith("\\"):
        return True
    parts = Path(name).parts
    return ".." in parts or (len(parts) > 0 and parts[0].endswith(":"))


def _is_within(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _rel(root: Path, child: Path) -> str:
    try:
        return child.relative_to(root).as_posix()
    except ValueError:
        return child.as_posix()


def _magic_label(data: bytes) -> str:
    if data.startswith(_ELF):
        return "ELF"
    if data.startswith(_PE):
        return "PE/MZ"
    return "Mach-O"


def _high_entropy(data: bytes) -> bool:
    return _shannon(data) >= 7.5


def _shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    length = len(data)
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def _hash_symlink_target_name(path: Path) -> str:
    hasher = hashlib.sha256()
    hasher.update(b"symlink\0")
    hasher.update(os.readlink(path).encode("utf-8", "surrogateescape"))
    return hasher.hexdigest()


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


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int | None, str | None]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line, finding.snippet)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
