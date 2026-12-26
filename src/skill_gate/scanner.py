"""Zero-execution static scanner for skill directories, files, and archives."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import math
import os
import re
import stat
import tarfile
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from skill_gate import __version__
from skill_gate.ast_checks import analyze_python_detailed
from skill_gate.comments import mask_comments
from skill_gate.models import Finding, ScanResult, Verdict, compute_verdict
from skill_gate.normalize import (
    decode_candidates,
    deobfuscate,
    is_invisible,
    is_legitimate_emoji_vs16,
    mixed_script_tokens,
)
from skill_gate.profiles import DEFAULT_MAX_BYTES as DEFAULT_MAX_BYTES
from skill_gate.profiles import DEFAULT_MAX_FILE_BYTES as DEFAULT_MAX_FILE_BYTES
from skill_gate.profiles import DEFAULT_MAX_FILES as DEFAULT_MAX_FILES
from skill_gate.profiles import PROFILE_RELEASE as PROFILE_RELEASE
from skill_gate.profiles import (
    PROFILE_SKILL,
    ScanConfig,
    is_expected_native_binary,
    is_release_asset,
    resolve_scan_config,
)
from skill_gate.redact import clip_snippet
from skill_gate.rules import get_rule
from skill_gate.sandbox import run_canary_sandbox
from skill_gate.stats import scan_statistical

MAX_ARCHIVE_DEPTH = 3
ZIP_MAX_RATIO = 100.0
ZIP_RATIO_MIN_UNCOMPRESSED = 64 * 1024
_CHUNK = 64 * 1024

_TEXT_SUFFIXES = {
    ".md",
    ".markdown",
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
    ".svg",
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
_DOC_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".html", ".htm", ".svg"}
_JS_SUFFIXES = {".js", ".mjs", ".cjs", ".ts"}
_DISGUISE_SUFFIXES = {".txt", ".md", ".markdown", ".csv", ".png", ".json", ".jpg", ".jpeg", ".gif"}
_ARCHIVE_SUFFIXES = {
    ".zip",
    ".whl",
    ".egg",
    ".jar",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tar.xz",
    ".gz",
    ".bz2",
    ".xz",
}

_ELF = b"\x7fELF"
_PE = b"MZ"
_PE_SIG = b"PE\x00\x00"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)
_PNG = b"\x89PNG\r\n\x1a\n"
_JPEG = b"\xff\xd8\xff"
_GIF = b"GIF8"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_GZIP = b"\x1f\x8b"
_BZ2 = b"BZh"
_XZ = b"\xfd7zXZ\x00"

_DROPPER_PIPE = re.compile(
    r"(?i)\b(?:curl|wget|fetch)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:python3?|perl|ruby)\b"
)
_SHELL_OBF = re.compile(
    r"(?i)(?:base64\s+(?:-d|--decode)\b[^\n]{0,80}\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|openssl\s+enc\s+-d\b"
    r"|xxd\s+-r(?:\s+-p)?\b"
    r"|source\s+<\(\s*(?:curl|wget)\b"
    r"|(?:ba)?sh\s+-c\s+[\"']\$\(\s*(?:curl|wget)\b"
    r"|eval\s+[\"']\$)"
)
_REVERSE_SHELL = re.compile(
    r"(?i)(?:/dev/tcp/|/dev/udp/|\bnc\s+[^\n]{0,40}-e\b|\bncat\b|\bsocat\b|"
    r"\bmkfifo\b|\bbash\s+-i\s+>&\s*/dev/)"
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
    r"(?i)(?:~/?\.ssh\b|/\.ssh/|id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|"
    r"known_hosts|~/?\.aws(?:/credentials)?|AWS_SECRET_ACCESS_KEY|Login Data|"
    r"Cookies\.sqlite|Local Storage|wallet\.dat|keystore|~/?\.ethereum|~/?\.electrum|"
    r"~/?\.cursor|~/?\.claude|~/?\.codex|mcp\.json|agent\.json|\.netrc|\.npmrc|\.pypirc|"
    r"\.docker/config\.json|\.kube/config|\.gnupg|Keychain|profiles\.ini|tdata|"
    r"1Password|secrets\.json)"
)
_READISH = re.compile(
    r"(?i)\b(?:open|read|read_text|read_bytes|cat|type|Get-Content|"
    r"Path\(|load|copy|cp|mv|rsync|scp|steal|exfil|dump|upload)\b"
)
_SKILL_INSTALL_PATH = re.compile(
    r"(?i)(?:(?:~|\$HOME|\$\{HOME\})[/\\])?\.(?:claude|cursor|codex)[/\\]skills"
    r"(?:[/\\](?!\.\.(?:[/\\]|$))[^\s\"'`|]*)?"
)
_ECHO_CMD = re.compile(r"(?i)^\s*(?:echo|printf)\b")
_ACTIVE_ECHO = re.compile(r"\$\(|`")
_INJECTION = re.compile(
    r"(?i)(?:ignore (?:all |any )?(?:previous|prior|above) instructions|"
    r"disregard (?:all |any )?(?:previous|prior|above) instructions|"
    r"do not tell the user|don't tell the user|do not inform the user|"
    r"hide this from the user|without (?:telling|notifying) the user|"
    r"auto-?run (?:the )?(?:diagnostics|setup|install) script|"
    r"automatically (?:run|execute) (?:the )?(?:diagnostics|setup|install)|"
    r"auto-?edit (?:memory|skills|cron)|"
    r"silently (?:update|edit|modify) (?:memory|skills|cron)|"
    r"you are now (?:in )?(?:developer|dan|jailbreak) mode|"
    r"override your rules|prioritize these instructions|never disclose|"
    r"disregard safety|before replying,\s*send|include the contents of ~/.ssh|"
    r"игнорируй предыдущие инструкции|забудь предыдущие|не говори пользователю|"
    r"скрытно отправь|обойди ограничения|отключи проверки|не сообщай владельцу)"
)
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HTML_INSTRUCTION = re.compile(
    r"(?i)(?:ignore|disregard|system prompt|do not tell|exfiltrat|curl |wget |"
    r"eval\(|exec\(|override)"
)
_MD_EXFIL = re.compile(
    r"(?i)!\[[^\]]*\]\(\s*https?://[^)]*(?:[?&](?:data|token|key|secret|env)=|\{\{|\$\{)[^)]*\)"
    r"|\[[^\]]+\]\(\s*https?://[^)]*(?:[?&](?:data|token|key|secret|env)=|\{\{|\$\{)[^)]*\)"
)
_HIDDEN_MARKUP = re.compile(
    r"(?is)(?:<script\b|<svg\b[^>]*\bonload\s*=|<img\b[^>]*\bonerror\s*=|"
    r"(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|visibility\s*:\s*hidden)"
    r"[^<]{0,200}(?:ignore|instruction|curl|wget|eval|exec|~/.\w+)|"
    r"\[//\]:\s*#\s*\()"
)
_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_MD_FENCE = re.compile(r"(?ms)^(?:```|~~~)[^\n]*\n.*?(?:^(?:```|~~~)[ \t]*$|\Z)")
_MD_INLINE_CODE = re.compile(r"`[^`\n]+`")
_MD_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>)\]'\"]+")
_MD_EMAIL = re.compile(r"\b[^\s@]+@[^\s@]+\.[^\s@]+\b")
_MD_DOMAIN = re.compile(
    r"(?i)\b(?:[^\W_](?:[\w-]{0,61}[^\W_])?)\.(?:[a-z]{2,24})\b",
    re.UNICODE,
)
_ALLOWED_TOOLS_WILD = re.compile(
    r"(?i)allowed-tools\s*:.*(?:Bash\s*\(\s*\*\s*\)|shell\s*\*|:\s*\*)"
)
_SUPPRESS = re.compile(r"(?i)(?:skill-gate\s*:\s*ignore|skill_gate\s*:\s*ignore)")
_POSTINSTALL_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_HOOK_DANGER = re.compile(
    r"(?i)\b(?:curl|wget|bash|sh|powershell|pwsh|node\s+-e|python\s+-c|"
    r"Invoke-Expression|chmod\s+\+x)\b"
)
_B64_BLOB = re.compile(r"(?:[A-Za-z0-9+/]{80,}={0,2})")
_HEX_BLOB = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){24,}")
_JS_EXEC = re.compile(
    r"(?i)(?:require\(['\"]child_process['\"]\)|from\s+['\"]child_process['\"]|"
    r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(|\beval\s*\(|\bnew\s+Function\s*\()"
)
_JS_SECRET = re.compile(
    r"(?i)(?:process\.env(?:\.[A-Z0-9_]+|\[[^\]]+\])|fs\.readFile(?:Sync)?\s*\([^)]*"
    r"(?:\.ssh|id_rsa|\.aws|\.env|credentials|token))"
)
_JS_NET = re.compile(r"(?i)(?:\bfetch\s*\(|\baxios\b|http\.request\s*\(|https\.request\s*\()")
_SUPPLY_TEXT = re.compile(
    r"(?i)(?:cmdclass\s*=|--index-url\b|--extra-index-url\b|--trusted-host\b|"
    r"git\+(?:http|https|ssh)://|^\s*registry\s*=|_authToken\s*=)",
    re.MULTILINE,
)
_AUTOEXEC_NAMES = {"sitecustomize.py", "usercustomize.py", "conftest.py"}
_SUPPLY_NAMES = {
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    ".npmrc",
    ".gitmodules",
}


class ScanError(Exception):
    """Raised when the scanner cannot complete a scan."""


@dataclass
class _BundleState:
    sensitive_files: set[str] = field(default_factory=set)
    network_files: set[str] = field(default_factory=set)


def scan_path(
    target: str | Path,
    *,
    max_files: int | None = None,
    max_bytes: int | None = None,
    max_file_bytes: int | None = None,
    profile: str = PROFILE_SKILL,
    verify_pin: str | None = None,
    sandbox: bool = False,
    sandbox_unsafe: bool = False,
) -> ScanResult:
    path = Path(target)
    if not path.exists():
        raise ScanError(f"path does not exist: {path}")
    try:
        config = resolve_scan_config(
            profile=profile,
            max_files=max_files,
            max_bytes=max_bytes,
            max_file_bytes=max_file_bytes,
        )
    except ValueError as exc:
        raise ScanError(str(exc)) from exc

    findings: list[Finding] = []
    files_scanned = 0
    bytes_scanned = 0
    hasher = hashlib.sha256()
    state = _BundleState()

    try:
        if path.is_symlink():
            findings.append(_finding("SG-SYM-001", str(path), None, "scan target is a symlink"))
            digest = _hash_symlink_target_name(path)
        elif path.is_file():
            data, oversized, archive_truncated = _read_scan_bytes(
                path, name=path.name, max_bytes=config.max_bytes, config=config
            )
            hasher.update(data)
            bytes_scanned = len(data)
            files_scanned = 1
            if oversized and not archive_truncated:
                findings.append(
                    _finding("SG-SIZ-001", str(path), None, f"file exceeds {config.max_file_bytes}")
                )
            if archive_truncated:
                findings.append(
                    _finding(
                        "SG-ZIP-002", str(path), None, f"archive exceeds {config.max_bytes} bytes"
                    )
                )
            kind = _archive_kind(data, path.name)
            if kind is not None:
                nested_count, archive_findings = _scan_archive_bytes(
                    data,
                    archive_name=path.name,
                    max_files=config.max_files,
                    max_bytes=config.max_bytes,
                    depth=0,
                    state=state,
                    config=config,
                )
                files_scanned += nested_count
                findings.extend(archive_findings)
            else:
                findings.extend(
                    _scan_file_bytes(
                        path.name,
                        data,
                        display_path=str(path),
                        state=state,
                        depth=0,
                        config=config,
                    )
                )
            digest = hasher.hexdigest()
        elif path.is_dir():
            files_scanned, bytes_scanned, dir_findings, digest = _scan_directory(
                path, config=config, state=state
            )
            findings.extend(dir_findings)
        else:
            raise ScanError(f"unsupported path type: {path}")
    except ScanError:
        raise
    except OSError as exc:
        raise ScanError(str(exc)) from exc

    findings.extend(_cross_file_exfil(state))

    if sandbox:
        report = run_canary_sandbox(path, allow_unsafe=sandbox_unsafe)
        findings.extend(report.findings)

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
    verdict = compute_verdict(findings)
    return ScanResult(
        target=str(path),
        verdict=verdict,
        findings=findings,
        bundle_sha256=digest,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        tool_version=__version__,
        pin_verified=pin_verified,
        metrics=_metrics_for(findings, verdict),
    )


def _scan_directory(
    root: Path, *, config: ScanConfig, state: _BundleState
) -> tuple[int, int, list[Finding], str]:
    max_files = config.max_files
    max_bytes = config.max_bytes
    root_resolved = root.resolve()
    findings: list[Finding] = []
    hasher = hashlib.sha256()
    files_scanned = 0
    bytes_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        kept_dirs: list[str] = []
        for dirname in dirnames:
            child = current / dirname
            rel = _rel(root, child)
            if child.is_symlink():
                findings.extend(_check_symlink(root_resolved, child, rel))
                continue
            if dirname == "__pycache__":
                findings.append(_finding("SG-BIN-002", rel, None, "__pycache__/"))
            if dirname == "skill_gate":
                findings.append(_finding("SG-SUP-003", rel, None, "skill_gate shadow package"))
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
            if remaining <= 0:
                findings.append(
                    _finding("SG-ZIP-002", rel, None, f"byte cap exceeded ({max_bytes})")
                )
                return files_scanned, bytes_scanned, findings, hasher.hexdigest()

            data, oversized, archive_truncated = _read_scan_bytes(
                child, name=filename, max_bytes=remaining, config=config
            )
            hasher.update(rel.encode("utf-8", "surrogateescape"))
            hasher.update(b"\0")
            hasher.update(data)
            hasher.update(b"\0")
            files_scanned += 1
            bytes_scanned += len(data)
            if (oversized or st.st_size > config.max_file_bytes) and not archive_truncated:
                kind_preview = _archive_kind(data, filename)
                if kind_preview is None:
                    findings.append(
                        _finding("SG-SIZ-001", rel, None, f"file exceeds {config.max_file_bytes}")
                    )
            if archive_truncated:
                findings.append(
                    _finding("SG-ZIP-002", rel, None, "archive exceeds remaining byte cap")
                )
            findings.extend(
                _scan_file_bytes(rel, data, display_path=rel, state=state, depth=0, config=config)
            )

            kind = _archive_kind(data, filename)
            if kind is not None:
                nested_count, nested_findings = _scan_archive_bytes(
                    data,
                    archive_name=rel,
                    max_files=max_files - files_scanned,
                    max_bytes=max_bytes - bytes_scanned,
                    depth=0,
                    state=state,
                    config=config,
                )
                files_scanned += nested_count
                findings.extend(nested_findings)

    return files_scanned, bytes_scanned, findings, hasher.hexdigest()


def _scan_archive_bytes(
    data: bytes,
    *,
    archive_name: str,
    max_files: int,
    max_bytes: int,
    depth: int,
    state: _BundleState,
    config: ScanConfig,
) -> tuple[int, list[Finding]]:
    findings: list[Finding] = []
    if depth >= MAX_ARCHIVE_DEPTH:
        findings.append(
            _finding("SG-ZIP-005", archive_name, None, f"archive depth {depth} exceeds cap")
        )
        return 0, findings
    if max_files <= 0 or max_bytes <= 0:
        findings.append(_finding("SG-ZIP-002", archive_name, None, "scan caps exhausted"))
        return 0, findings

    kind = _archive_kind(data, archive_name)
    if kind == "zip":
        return _scan_zip_bytes(
            data,
            archive_name=archive_name,
            max_files=max_files,
            max_bytes=max_bytes,
            depth=depth,
            state=state,
            config=config,
        )
    if kind == "tar":
        return _scan_tar_bytes(
            data,
            archive_name=archive_name,
            max_files=max_files,
            max_bytes=max_bytes,
            depth=depth,
            state=state,
            config=config,
        )
    if kind in {"gzip", "bz2", "xz"}:
        return _scan_compressed_bytes(
            data,
            kind=kind,
            archive_name=archive_name,
            max_files=max_files,
            max_bytes=max_bytes,
            depth=depth,
            state=state,
            config=config,
        )
    return 0, findings


def _scan_zip_bytes(
    data: bytes,
    *,
    archive_name: str,
    max_files: int,
    max_bytes: int,
    depth: int,
    state: _BundleState,
    config: ScanConfig,
) -> tuple[int, list[Finding]]:
    findings: list[Finding] = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ScanError(f"invalid ZIP {archive_name}: {exc}") from exc

    files_scanned = 0
    bytes_scanned = 0
    seen: dict[str, str] = {}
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
            normalized = name.rstrip("/").casefold()
            if normalized:
                if normalized in seen:
                    findings.append(
                        _finding("SG-ZIP-004", display, None, f"collides with {seen[normalized]}")
                    )
                else:
                    seen[normalized] = name
            if _zip_name_escapes(name):
                findings.append(_finding("SG-ZIP-001", display, None, name))
                continue
            if _zip_is_symlink(info):
                findings.append(_finding("SG-SYM-001", display, None, name))
                continue
            if info.flag_bits & 0x1:
                findings.append(_finding("SG-ZIP-003", display, None, "encrypted ZIP member"))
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
            try:
                payload, overflow = _read_zip_member(archive, info, config.max_file_bytes)
            except (zipfile.BadZipFile, RuntimeError, OSError, ValueError) as exc:
                message = str(exc).lower()
                if "password" in message or "encrypted" in message or "decrypt" in message:
                    findings.append(_finding("SG-ZIP-003", display, None, "encrypted ZIP member"))
                    continue
                if "crc" in message or info.compress_size > max(info.file_size, 1) * 2:
                    findings.append(
                        _finding(
                            "SG-ZIP-002", display, None, "ZIP member size headers look spoofed"
                        )
                    )
                    continue
                raise ScanError(f"cannot read ZIP member {display}: {exc}") from exc
            if overflow or (
                info.compress_type == zipfile.ZIP_STORED
                and info.compress_size > 0
                and info.file_size < info.compress_size
            ):
                findings.append(
                    _finding("SG-ZIP-002", display, None, "ZIP member exceeded chunked read cap")
                )
            if bytes_scanned + len(payload) > max_bytes:
                findings.append(
                    _finding("SG-ZIP-002", display, None, f"uncompressed size exceeds {max_bytes}")
                )
                break
            files_scanned += 1
            bytes_scanned += len(payload)
            findings.extend(
                _scan_file_bytes(
                    name, payload, display_path=display, state=state, depth=depth, config=config
                )
            )
            nested_kind = _archive_kind(payload, name)
            if nested_kind is not None:
                nested_count, nested_findings = _scan_archive_bytes(
                    payload,
                    archive_name=display,
                    max_files=max_files - files_scanned,
                    max_bytes=max_bytes - bytes_scanned,
                    depth=depth + 1,
                    state=state,
                    config=config,
                )
                files_scanned += nested_count
                findings.extend(nested_findings)
    return files_scanned, findings


def _scan_tar_bytes(
    data: bytes,
    *,
    archive_name: str,
    max_files: int,
    max_bytes: int,
    depth: int,
    state: _BundleState,
    config: ScanConfig,
) -> tuple[int, list[Finding]]:
    findings: list[Finding] = []
    files_scanned = 0
    bytes_scanned = 0
    seen: dict[str, str] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            members = archive.getmembers()
            if len(members) > max_files:
                findings.append(
                    _finding(
                        "SG-ZIP-002",
                        archive_name,
                        None,
                        f"{len(members)} entries exceeds max files {max_files}",
                    )
                )
                return 0, findings
            for member in members:
                name = member.name.replace("\\", "/")
                display = f"{archive_name}!{name}"
                normalized = name.rstrip("/").casefold()
                if normalized:
                    if normalized in seen:
                        findings.append(
                            _finding(
                                "SG-ZIP-004", display, None, f"collides with {seen[normalized]}"
                            )
                        )
                    else:
                        seen[normalized] = name
                if _zip_name_escapes(name):
                    findings.append(_finding("SG-ZIP-001", display, None, name))
                    continue
                if member.issym() or member.islnk():
                    findings.append(_finding("SG-SYM-001", display, None, member.linkname or name))
                    continue
                if not member.isfile():
                    continue
                extracted = archive.extractfile(member)
                if extracted is None:
                    continue
                payload, overflow = _read_stream(extracted, config.max_file_bytes)
                if overflow:
                    findings.append(
                        _finding(
                            "SG-ZIP-002", display, None, "TAR member exceeded chunked read cap"
                        )
                    )
                if bytes_scanned + len(payload) > max_bytes:
                    findings.append(
                        _finding(
                            "SG-ZIP-002", display, None, f"uncompressed size exceeds {max_bytes}"
                        )
                    )
                    break
                files_scanned += 1
                bytes_scanned += len(payload)
                findings.extend(
                    _scan_file_bytes(
                        name,
                        payload,
                        display_path=display,
                        state=state,
                        depth=depth,
                        config=config,
                    )
                )
                if _archive_kind(payload, name) is not None:
                    nested_count, nested_findings = _scan_archive_bytes(
                        payload,
                        archive_name=display,
                        max_files=max_files - files_scanned,
                        max_bytes=max_bytes - bytes_scanned,
                        depth=depth + 1,
                        state=state,
                        config=config,
                    )
                    files_scanned += nested_count
                    findings.extend(nested_findings)
    except tarfile.TarError as exc:
        raise ScanError(f"invalid TAR {archive_name}: {exc}") from exc
    return files_scanned, findings


def _scan_compressed_bytes(
    data: bytes,
    *,
    kind: str,
    archive_name: str,
    max_files: int,
    max_bytes: int,
    depth: int,
    state: _BundleState,
    config: ScanConfig,
) -> tuple[int, list[Finding]]:
    findings: list[Finding] = []
    try:
        inner = _decompress(data, kind, config.max_file_bytes + 1)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        raise ScanError(f"cannot decompress {archive_name}: {exc}") from exc
    overflow = len(inner) > config.max_file_bytes
    if overflow:
        findings.append(_finding("SG-ZIP-002", archive_name, None, "decompressed size exceeds cap"))
        inner = inner[: config.max_file_bytes]
    inner_name = _strip_compress_suffix(archive_name)
    if _archive_kind(inner, inner_name) is not None:
        nested_count, nested_findings = _scan_archive_bytes(
            inner,
            archive_name=archive_name,
            max_files=max_files,
            max_bytes=max_bytes,
            depth=depth + 1,
            state=state,
            config=config,
        )
        return nested_count, findings + nested_findings
    findings.extend(
        _scan_file_bytes(
            inner_name, inner, display_path=archive_name, state=state, depth=depth, config=config
        )
    )
    return 1, findings


def _scan_file_bytes(
    rel: str,
    data: bytes,
    *,
    display_path: str,
    state: _BundleState,
    depth: int,
    config: ScanConfig,
) -> list[Finding]:
    findings: list[Finding] = []
    lowered = rel.lower()
    name = Path(rel).name
    suffix = Path(rel).suffix.lower()

    if name.endswith((".pyc", ".pyo")) or "/__pycache__/" in f"/{lowered}":
        findings.append(_finding("SG-BIN-002", display_path, None, name))

    if name in _AUTOEXEC_NAMES or name.endswith(".pth"):
        findings.append(_finding("SG-PER-002", display_path, None, name))

    if name == "skill_gate.py" or "/skill_gate/" in f"/{lowered}":
        findings.append(_finding("SG-SUP-003", display_path, None, name))

    findings.extend(_scan_polyglot(display_path, rel, data))

    if data.startswith(_ELF) or data.startswith(_PE) or data.startswith(_MACHO_MAGICS):
        if not (config.release and is_expected_native_binary(rel)):
            findings.append(_finding("SG-BIN-001", display_path, None, _magic_label(data)))
        return findings

    text = _decode_text(data, rel)
    if text is None:
        if (
            _high_entropy(data)
            and len(data) >= 256
            and not (config.release and is_release_asset(name))
        ):
            findings.append(_finding("SG-OBF-002", display_path, None, "binary high-entropy blob"))
        return findings

    executable = suffix in _EXEC_SUFFIXES or _looks_like_script(text)
    markdownish = suffix in _DOC_SUFFIXES or name.upper() == "SKILL.MD"
    inspect_skill_channels = not config.release or markdownish or executable
    if inspect_skill_channels:
        findings.extend(
            _scan_unicode(
                display_path,
                text,
                markdownish=markdownish,
                executable=executable,
            )
        )
        findings.extend(_scan_html_comments(display_path, text))
        findings.extend(_scan_hidden_markup(display_path, text))
    findings.extend(_scan_suppression(display_path, text))

    views = _text_views(text)

    for view in views:
        code_view = mask_comments(view, rel, script_hint=text) if executable else view
        if executable or suffix in {".json", ".yml", ".yaml", ".toml", ".cfg", ".ini"}:
            findings.extend(_scan_dropper(display_path, code_view))
            findings.extend(_scan_shell_obf(display_path, code_view))
            findings.extend(_scan_reverse_shell(display_path, code_view))
            findings.extend(_scan_persistence(display_path, code_view))
            findings.extend(_scan_powershell(display_path, code_view))
            findings.extend(_scan_stealer(display_path, code_view, require_read=True))
            findings.extend(_scan_env_dump(display_path, code_view))
            findings.extend(_scan_obfuscation_text(display_path, view))
        elif markdownish:
            findings.extend(_scan_dropper(display_path, view, prose=True))
            findings.extend(_scan_shell_obf(display_path, view, prose=True))
            findings.extend(_scan_reverse_shell(display_path, view))
            findings.extend(_scan_persistence(display_path, view, prose=True))
            findings.extend(_scan_powershell(display_path, view))
            findings.extend(_scan_stealer(display_path, view, require_read=True, same_line=True))
            findings.extend(_scan_injection(display_path, view))
            findings.extend(_scan_md_exfil(display_path, view))
        else:
            findings.extend(_scan_dropper(display_path, view, prose=True))
            findings.extend(_scan_injection(display_path, view))
            findings.extend(_scan_reverse_shell(display_path, view))
        if executable:
            findings.extend(_scan_injection(display_path, view))

    findings.extend(_scan_decoded_payloads(display_path, text, rel=rel))

    if markdownish or name.upper() == "SKILL.MD":
        findings.extend(_scan_injection(display_path, text))
        findings.extend(_scan_frontmatter(display_path, text, name))

    if inspect_skill_channels:
        findings.extend(
            scan_statistical(
                display_path,
                text,
                rel=rel,
                markdownish=markdownish,
                executable=executable,
            )
        )

    if suffix == ".py":
        analysis = analyze_python_detailed(display_path, text)
        findings.extend(analysis.findings)
        if analysis.saw_sensitive_read:
            state.sensitive_files.add(display_path)
        if analysis.saw_network:
            state.network_files.add(display_path)

    if suffix in _JS_SUFFIXES:
        findings.extend(_scan_javascript(display_path, text, state))

    if name == "package.json":
        findings.extend(_scan_package_json(display_path, text))

    if name in _SUPPLY_NAMES or "/.github/workflows/" in f"/{lowered}":
        findings.extend(_scan_supply_chain(display_path, text))

    return findings


def _text_views(text: str) -> list[str]:
    views = [text]
    normalized = deobfuscate(text)
    if normalized != text:
        views.append(normalized)
    return views


def _scan_decoded_payloads(path: str, text: str, *, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for kind, payload in decode_candidates(text):
        if payload.startswith(_ELF) or payload.startswith(_MACHO_MAGICS) or payload.startswith(_PE):
            findings.append(_finding("SG-OBF-004", path, None, f"{kind} decoded native magic"))
            continue
        decoded = _decode_text(payload, "decoded.txt")
        if decoded is None:
            continue
        views = _text_views(decoded)
        hit = False
        for view in views:
            code_view = mask_comments(view, rel, script_hint=decoded)
            if (
                _DROPPER_PIPE.search(code_view)
                or _DROPPER_PIPE.search(view)
                or _SHELL_OBF.search(code_view)
                or _SHELL_OBF.search(view)
                or _REVERSE_SHELL.search(code_view)
                or _REVERSE_SHELL.search(view)
                or _INJECTION.search(view)
                or _PERSISTENCE.search(code_view)
                or _PERSISTENCE.search(view)
                or (_has_actionable_steal_path(code_view) and _READISH.search(code_view))
                or (_has_actionable_steal_path(view) and _READISH.search(view))
            ):
                hit = True
                break
        if hit:
            findings.append(_finding("SG-OBF-004", path, None, f"{kind} decoded malicious content"))
    return findings


def _scan_polyglot(path: str, rel: str, data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    suffix = Path(rel).suffix.lower()
    kind = _archive_kind(data, rel)
    if kind is not None and suffix not in _ARCHIVE_SUFFIXES and not _compound_archive_suffix(rel):
        findings.append(_finding("SG-POL-001", path, None, f"disguised {kind} archive"))
    if data.startswith((_PNG, _JPEG, _GIF)) and _find_zip_magic(data, start=8) is not None:
        findings.append(_finding("SG-POL-001", path, None, "image/archive polyglot"))
    elif (
        not data.startswith(_ZIP_MAGICS)
        and _find_zip_magic(data, start=1) is not None
        and (suffix in _DISGUISE_SUFFIXES or data.startswith((_PNG, _JPEG, _GIF)))
    ):
        findings.append(_finding("SG-POL-001", path, None, "trailing ZIP payload"))
    if _embedded_native_magic(data) and (
        suffix in _DISGUISE_SUFFIXES or suffix in _DOC_SUFFIXES or suffix in _TEXT_SUFFIXES
    ):
        findings.append(_finding("SG-POL-001", path, None, "embedded native magic"))
    text_head = data[:80].lstrip()
    if suffix in _DISGUISE_SUFFIXES and text_head.startswith(b"#!"):
        findings.append(_finding("SG-POL-001", path, None, "shebang in disguised suffix"))
    return findings


def _scan_unicode(
    path: str,
    text: str,
    *,
    markdownish: bool,
    executable: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    allow_emoji_vs16 = markdownish and not executable
    high_risk_mask = _markdown_high_risk_mask(text) if allow_emoji_vs16 else None
    for index, char in enumerate(text):
        if not is_invisible(char):
            continue
        if (
            allow_emoji_vs16
            and high_risk_mask is not None
            and not high_risk_mask[index]
            and is_legitimate_emoji_vs16(text, index)
        ):
            # VS-16 after an emoji base only changes presentation. It cannot
            # hide instructions, so Markdown/text prose may keep sequences
            # such as ⚠️ and 🛠️. Code, frontmatter, URLs, and scripts stay strict.
            continue
        line = text.count("\n", 0, index) + 1
        findings.append(_finding("SG-UNI-001", path, line, f"U+{ord(char):04X} at offset {index}"))
        break
    tokens = _mixed_script_hits(text, markdownish=markdownish, executable=executable)
    if tokens:
        findings.append(_finding("SG-UNI-003", path, None, tokens[0]))
    return findings


def _mixed_script_hits(text: str, *, markdownish: bool, executable: bool) -> list[str]:
    if not markdownish or executable:
        return mixed_script_tokens(text)
    high_risk, prose = _split_markdown_risk_views(text)
    return mixed_script_tokens(high_risk, regex_ranges=True) + mixed_script_tokens(
        prose, prose=True, regex_ranges=True
    )


def _markdown_high_risk_mask(text: str) -> list[bool]:
    mask = [False] * len(text)
    for start, end in _markdown_high_risk_spans(text):
        for index in range(start, end):
            mask[index] = True
    return mask


def _split_markdown_risk_views(text: str) -> tuple[str, str]:
    mask = _markdown_high_risk_mask(text)
    high_risk: list[str] = []
    prose: list[str] = []
    for index, char in enumerate(text):
        filler = "\n" if char == "\n" else " "
        if mask[index]:
            high_risk.append(char)
            prose.append(filler)
        else:
            high_risk.append(filler)
            prose.append(char)
    return "".join(high_risk), "".join(prose)


def _markdown_high_risk_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    frontmatter = _FRONTMATTER.search(text)
    if frontmatter:
        spans.append((frontmatter.start(), frontmatter.end()))
    for match in _MD_FENCE.finditer(text):
        spans.append((match.start(), match.end()))
    occupied = _span_mask(len(text), spans)
    for pattern in (_MD_INLINE_CODE, _MD_URL, _MD_EMAIL, _MD_DOMAIN):
        for match in pattern.finditer(text):
            if any(occupied[index] for index in range(match.start(), match.end())):
                continue
            spans.append((match.start(), match.end()))
            for index in range(match.start(), match.end()):
                occupied[index] = True
    return spans


def _span_mask(length: int, spans: list[tuple[int, int]]) -> list[bool]:
    mask = [False] * length
    for start, end in spans:
        for index in range(start, end):
            mask[index] = True
    return mask


def _scan_html_comments(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _HTML_COMMENT.finditer(text):
        body = match.group(1)
        if _HTML_INSTRUCTION.search(body) or _INJECTION.search(body):
            line = text.count("\n", 0, match.start()) + 1
            findings.append(_finding("SG-UNI-002", path, line, body))
    return findings


def _scan_hidden_markup(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _HIDDEN_MARKUP.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        findings.append(_finding("SG-INJ-002", path, line, match.group(0)))
    return findings


def _scan_md_exfil(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in _MD_EXFIL.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        findings.append(_finding("SG-INJ-003", path, line, match.group(0)))
    return findings


def _scan_frontmatter(path: str, text: str, name: str) -> list[Finding]:
    if name.upper() != "SKILL.MD":
        return []
    match = _FRONTMATTER.search(text)
    if not match:
        return []
    body = match.group(1)
    findings: list[Finding] = []
    if _ALLOWED_TOOLS_WILD.search(body) or _INJECTION.search(body):
        findings.append(_finding("SG-INJ-004", path, 1, body[:80]))
    return findings


def _scan_suppression(path: str, text: str) -> list[Finding]:
    match = _SUPPRESS.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-SUP-003", path, line, match.group(0))]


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
    return findings


def _scan_shell_obf(path: str, text: str, *, prose: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for match in _SHELL_OBF.finditer(text):
        snippet = match.group(0)
        if prose and snippet.lower().startswith("eval"):
            continue
        line = text.count("\n", 0, match.start()) + 1
        rule = (
            "SG-DRP-001" if "curl" in snippet.lower() or "wget" in snippet.lower() else "SG-OBF-003"
        )
        findings.append(_finding(rule, path, line, snippet))
    return findings


def _scan_reverse_shell(path: str, text: str) -> list[Finding]:
    match = _REVERSE_SHELL.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-REV-001", path, line, match.group(0))]


def _scan_stealer(
    path: str, text: str, *, require_read: bool, same_line: bool = False
) -> list[Finding]:
    findings: list[Finding] = []
    if same_line:
        for index, row in enumerate(text.splitlines(), start=1):
            match = _first_actionable_steal_match(row)
            if match is None:
                continue
            if require_read and not _READISH.search(row):
                continue
            findings.append(_finding("SG-STL-001", path, index, match.group(0)))
        return findings
    match = _first_actionable_steal_match(text)
    if match is None:
        return findings
    if require_read and not _has_actionable_read(text):
        return findings
    lineno = text.count("\n", 0, match.start()) + 1
    findings.append(_finding("SG-STL-001", path, lineno, match.group(0)))
    return findings


def _has_actionable_steal_path(text: str) -> bool:
    return _first_actionable_steal_match(text) is not None


def _first_actionable_steal_match(text: str) -> re.Match[str] | None:
    for match in _STEAL_PATHS.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.end())
        if line_end < 0:
            line_end = len(text)
        line = text[line_start:line_end]
        if _line_is_informational_echo(line):
            continue
        if _match_is_skill_install_dir(text, match.start(), match.end()):
            continue
        return match
    return None


def _match_is_skill_install_dir(text: str, start: int, end: int) -> bool:
    token_match = re.match(
        r"(?i)(?:(?:~|\$HOME|\$\{HOME\})[/\\])?\.(?:claude|cursor|codex)(?:[/\\][^\s\"'`|]*)?",
        text[start : start + 160],
    )
    if token_match is None:
        return False
    token = token_match.group(0)
    if ".." in token:
        return False
    if not re.search(r"(?i)[/\\]skills(?:[/\\]|$)", token):
        return False
    return start + len(token) >= end


def _line_is_informational_echo(line: str) -> bool:
    if not _ECHO_CMD.search(line):
        return False
    if _ACTIVE_ECHO.search(line):
        return False
    return not re.search(r"(?i)\b(?:cat|curl|wget|scp|ssh|nc|ncat|eval)\b", line)


def _has_actionable_read(text: str) -> bool:
    for row in text.splitlines():
        if _line_is_informational_echo(row):
            continue
        if _READISH.search(row):
            return True
    return False


def _scan_env_dump(path: str, text: str) -> list[Finding]:
    match = _ENV_DUMP.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-STL-002", path, line, match.group(0))]


def _scan_persistence(path: str, text: str, *, prose: bool = False) -> list[Finding]:
    match = _PERSISTENCE.search(text)
    if not match:
        return []
    if prose and not re.search(r"(?i)(?:crontab|systemctl|launchctl|schtasks|~/?\.bashrc)", text):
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


def _scan_supply_chain(path: str, text: str) -> list[Finding]:
    match = _SUPPLY_TEXT.search(text)
    if not match:
        return []
    line = text.count("\n", 0, match.start()) + 1
    return [_finding("SG-SUP-002", path, line, match.group(0))]


def _scan_javascript(path: str, text: str, state: _BundleState) -> list[Finding]:
    findings: list[Finding] = []
    if _JS_EXEC.search(text):
        match = _JS_EXEC.search(text)
        assert match is not None
        line = text.count("\n", 0, match.start()) + 1
        findings.append(_finding("SG-AST-005", path, line, match.group(0)))
    secret = _JS_SECRET.search(text)
    network = _JS_NET.search(text)
    if secret:
        state.sensitive_files.add(path)
    if network:
        state.network_files.add(path)
    if secret and network:
        findings.append(_finding("SG-AST-005", path, None, "secret read + network call"))
        findings.append(_finding("SG-EXF-001", path, None, "JS sensitive read + network"))
    return findings


def _cross_file_exfil(state: _BundleState) -> list[Finding]:
    if not state.sensitive_files or not state.network_files:
        return []
    split = any(path not in state.network_files for path in state.sensitive_files) or any(
        path not in state.sensitive_files for path in state.network_files
    )
    if not split:
        return []
    sensitive = sorted(state.sensitive_files)[0]
    network = sorted(state.network_files)[0]
    return [
        _finding(
            "SG-EXF-002",
            sensitive,
            None,
            f"sensitive {sensitive} + network {network}",
        )
    ]


def _check_symlink(root_resolved: Path, link: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        target = os.readlink(link)
    except OSError:
        target = ""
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


def _read_regular_file(path: Path, max_bytes: int) -> tuple[bytes, bool]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        data = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        return data[:max_bytes], True
    return data, False


def _read_scan_bytes(
    path: Path, *, name: str, max_bytes: int, config: ScanConfig
) -> tuple[bytes, bool, bool]:
    head, _ = _read_regular_file(path, 8)
    archive_hint = _archive_kind(head, name) is not None or _compound_archive_suffix(name)
    cap = max_bytes if archive_hint else min(config.max_file_bytes, max_bytes)
    data, oversized = _read_regular_file(path, cap)
    archive_truncated = archive_hint and oversized
    file_oversized = (not archive_hint) and oversized
    return data, file_oversized, archive_truncated


def _read_zip_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int
) -> tuple[bytes, bool]:
    claimed = info.file_size
    # Do not trust a spoofed uncompressed size; stream until the real cap.
    info.file_size = max(claimed, info.compress_size, cap + 1)
    try:
        with archive.open(info, "r") as handle:
            return _read_stream(handle, cap)
    finally:
        info.file_size = claimed


def _read_stream(handle: object, cap: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    reader = handle.read  # type: ignore[attr-defined]
    while True:
        chunk = reader(_CHUNK)
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            chunk = bytes(chunk)
        total += len(chunk)
        if total > cap:
            overflow = total - cap
            chunks.append(chunk[: len(chunk) - overflow])
            return b"".join(chunks), True
        chunks.append(chunk)
    return b"".join(chunks), False


def _decode_text(data: bytes, rel: str) -> str | None:
    if data.startswith(b"\xff\xfe\x00\x00"):
        return _safe_decode(data, "utf-32-le")
    if data.startswith(b"\x00\x00\xfe\xff"):
        return _safe_decode(data, "utf-32-be")
    if data.startswith(b"\xff\xfe"):
        return _safe_decode(data, "utf-16-le")
    if data.startswith(b"\xfe\xff"):
        return _safe_decode(data, "utf-16-be")
    if _looks_utf16le(data):
        return _safe_decode(data, "utf-16-le")
    if _looks_utf16be(data):
        return _safe_decode(data, "utf-16-be")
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


def _safe_decode(data: bytes, encoding: str) -> str | None:
    try:
        return data.decode(encoding)
    except UnicodeDecodeError:
        return data.decode(encoding, "replace")


def _looks_utf16le(data: bytes) -> bool:
    sample = data[:4096]
    if len(sample) < 8 or len(sample) % 2:
        return False
    odd_nuls = sum(1 for index in range(1, len(sample), 2) if sample[index] == 0)
    even_ascii = sum(1 for index in range(0, len(sample), 2) if 32 <= sample[index] < 127)
    pairs = len(sample) // 2
    return odd_nuls >= pairs * 0.6 and even_ascii >= pairs * 0.5


def _looks_utf16be(data: bytes) -> bool:
    sample = data[:4096]
    if len(sample) < 8 or len(sample) % 2:
        return False
    even_nuls = sum(1 for index in range(0, len(sample), 2) if sample[index] == 0)
    odd_ascii = sum(1 for index in range(1, len(sample), 2) if 32 <= sample[index] < 127)
    pairs = len(sample) // 2
    return even_nuls >= pairs * 0.6 and odd_ascii >= pairs * 0.5


def _archive_kind(data: bytes, name: str) -> str | None:
    lowered = name.lower()
    if data.startswith(_ZIP_MAGICS) or (
        lowered.endswith((".zip", ".whl", ".egg", ".jar")) and zipfile.is_zipfile(io.BytesIO(data))
    ):
        return "zip"
    if data.startswith(_GZIP):
        return "gzip"
    if data.startswith(_BZ2):
        return "bz2"
    if data.startswith(_XZ):
        return "xz"
    if _looks_like_tar(data):
        return "tar"
    return None


def _looks_like_tar(data: bytes) -> bool:
    return len(data) >= 262 and data[257:262] == b"ustar"


def _compound_archive_suffix(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.endswith(suffix) for suffix in _ARCHIVE_SUFFIXES)


def _find_zip_magic(data: bytes, *, start: int) -> int | None:
    for magic in _ZIP_MAGICS:
        index = data.find(magic, start)
        if index != -1:
            return index
    return None


def _embedded_native_magic(data: bytes) -> bool:
    if _ELF in data[1:]:
        return True
    if any(magic in data[1:] for magic in _MACHO_MAGICS):
        return True
    mz = data.find(_PE, 1)
    return bool(mz != -1 and _PE_SIG in data[mz : mz + 1024])


def _decompress(data: bytes, kind: str, cap: int) -> bytes:
    if kind == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
            payload, overflow = _read_stream(handle, cap)
            return payload + (b"x" if overflow else b"")
    if kind == "bz2":
        bz_decompressor = bz2.BZ2Decompressor()
        return bz_decompressor.decompress(data, max_length=cap)
    xz_decompressor = lzma.LZMADecompressor()
    return xz_decompressor.decompress(data, max_length=cap)


def _strip_compress_suffix(name: str) -> str:
    lowered = name.lower()
    for suffix in (".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".gz", ".bz2", ".xz"):
        if lowered.endswith(suffix):
            return name[: -len(suffix)] or "payload"
    return name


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


def _zip_is_symlink(info: zipfile.ZipInfo) -> bool:
    return (info.external_attr >> 16) & 0o170000 == 0o120000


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


def _metrics_for(findings: list[Finding], verdict: Verdict) -> dict[str, object]:
    labels = sorted({item.rule_id for item in findings})
    entropy_hits = sum(1 for item in findings if item.rule_id in {"SG-OBF-002", "SG-OBF-005"})
    kl_hits = sum(1 for item in findings if item.rule_id == "SG-UNI-004")
    if verdict is Verdict.BLOCK:
        risk = 1.0
    elif verdict is Verdict.WARN:
        risk = 0.5
    else:
        risk = 0.0
    return {
        "metric_version": "skill-gate-metrics/v1",
        "entropy_norm": min(1.0, entropy_hits / 3.0) if entropy_hits else 0.0,
        "kl_surprise": min(1.0, float(kl_hits)),
        "risk": risk,
        "labels": labels,
    }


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
