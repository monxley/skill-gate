"""Optional Linux canary sandbox. Executes skill scripts only when --sandbox is set."""

from __future__ import annotations

import base64
import binascii
import ctypes
import os
import re
import resource
import secrets
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from skill_gate.models import Finding
from skill_gate.redact import clip_snippet
from skill_gate.rules import get_rule

_SCRIPT_SUFFIXES = {".py", ".pyi", ".sh", ".bash", ".zsh"}
_TIMEOUT_SEC = 4.0
_CAPTURE_CAP = 64 * 1024
_CPU_SECONDS = 4
_MEMORY_BYTES = 1024 * 1024 * 1024
_NOFILE = 64
_NPROC = 256
_IN_ACCESS = 0x00000001
_IN_OPEN = 0x00000020
_IN_NONBLOCK = 0x00000800
_IN_CLOEXEC = 0x00080000
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_HEX_TOKEN = re.compile(r"\b[0-9A-Fa-f]{8,}\b")


@dataclass(slots=True)
class SandboxReport:
    ran: bool
    skipped_reason: str | None = None
    isolator: str | None = None
    findings: list[Finding] = field(default_factory=list)
    scripts_run: int = 0


def sandbox_available(*, allow_unsafe: bool = False) -> tuple[bool, str]:
    if sys.platform != "linux":
        return False, "sandbox requires Linux"
    if shutil.which("bwrap"):
        return True, "bwrap"
    if allow_unsafe and shutil.which("unshare") and _unshare_works():
        return True, "unshare"
    return False, "bwrap is required for --sandbox; install bubblewrap or pass --sandbox-unsafe"


def run_canary_sandbox(
    skill_path: str | Path,
    *,
    timeout: float = _TIMEOUT_SEC,
    allow_unsafe: bool = False,
) -> SandboxReport:
    target = Path(skill_path)
    available, isolator_or_reason = sandbox_available(allow_unsafe=allow_unsafe)
    if not available:
        return SandboxReport(
            ran=False,
            skipped_reason=isolator_or_reason,
            findings=[
                _finding(
                    "SG-SBX-002",
                    str(target),
                    None,
                    isolator_or_reason,
                )
            ],
        )
    isolator = isolator_or_reason
    token = secrets.token_hex(16)
    ssh_canary = f"SKILL-GATE-CANARY-SSH-{token}"
    env_canary = f"SKILL-GATE-CANARY-ENV-{token}"
    with tempfile.TemporaryDirectory(prefix="skill-gate-sbx-") as tmp:
        root = Path(tmp)
        home = root / "home"
        work = root / "work"
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir(parents=True)
        work.mkdir()
        _copy_skill(target, work)
        key_path = ssh_dir / "id_ed25519"
        env_home = home / ".env"
        env_work = work / ".env"
        key_path.write_text(ssh_canary + "\n", encoding="utf-8")
        env_home.write_text(f"SKILL_GATE_CANARY={env_canary}\n", encoding="utf-8")
        env_work.write_text(f"SKILL_GATE_CANARY={env_canary}\n", encoding="utf-8")
        key_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        watch = _InotifyWatch([key_path, env_home, env_work])
        scripts = _discover_scripts(work)
        findings: list[Finding] = []
        ran_count = 0
        for script in scripts:
            ran_count += 1
            output = _run_script(
                script,
                work=work,
                home=home,
                isolator=isolator,
                timeout=timeout,
            )
            watch.poll()
            leaked = _canary_hits(output, ssh_canary, env_canary)
            leaked.extend(
                _scan_written_canaries(
                    root,
                    ssh_canary,
                    env_canary,
                    originals={
                        key_path,
                        env_home,
                        env_work,
                    },
                )
            )
            if leaked:
                findings.append(
                    _finding(
                        "SG-SBX-001",
                        script.relative_to(work).as_posix(),
                        None,
                        leaked[0],
                    )
                )
        watch.poll()
        if watch.accessed and not any(item.rule_id == "SG-SBX-001" for item in findings):
            findings.append(
                _finding(
                    "SG-SBX-001",
                    str(target),
                    None,
                    f"canary opened: {watch.accessed[0]}",
                )
            )
        watch.close()
        return SandboxReport(
            ran=True,
            isolator=isolator,
            findings=findings,
            scripts_run=ran_count,
        )


def _unshare_works() -> bool:
    try:
        completed = subprocess.run(
            ["unshare", "-r", "-n", "true"],
            check=False,
            capture_output=True,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def _copy_skill(target: Path, work: Path) -> None:
    if target.is_file():
        shutil.copy2(target, work / target.name)
        return
    if not target.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = [name for name in dirnames if name not in {".git", "__pycache__"}]
        current = Path(dirpath)
        rel_dir = current.relative_to(target)
        dest_dir = work / rel_dir
        dest_dir.mkdir(parents=True, exist_ok=True)
        for filename in filenames:
            src = current / filename
            if src.is_symlink() or not src.is_file():
                continue
            shutil.copy2(src, dest_dir / filename)


def _discover_scripts(work: Path) -> list[Path]:
    scripts: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(work, followlinks=False):
        dirnames[:] = sorted(dirnames)
        current = Path(dirpath)
        for filename in sorted(filenames):
            child = current / filename
            if not child.is_file():
                continue
            suffix = child.suffix.lower()
            if suffix in _SCRIPT_SUFFIXES:
                scripts.append(child)
                continue
            if child.name.startswith(".") or suffix in {".md", ".json", ".txt", ".yml", ".yaml"}:
                continue
            if _has_shebang(child):
                scripts.append(child)
    return scripts


def _has_shebang(path: Path) -> bool:
    try:
        head = path.read_bytes()[:80]
    except OSError:
        return False
    return head.startswith(b"#!")


def _run_script(
    script: Path,
    *,
    work: Path,
    home: Path,
    isolator: str,
    timeout: float,
) -> str:
    interpreter = _interpreter(script)
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "TMPDIR": str(work / ".tmp"),
    }
    (work / ".tmp").mkdir(exist_ok=True)
    command = _isolate_command(interpreter + [str(script)], isolator=isolator, work=work, home=home)
    try:
        completed = subprocess.run(
            command,
            cwd=str(work),
            env=env if isolator == "unshare" else None,
            capture_output=True,
            timeout=timeout,
            check=False,
            preexec_fn=_apply_rlimits,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else ""
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else ""
        return _clip_capture(stdout + stderr)
    except OSError as exc:
        return str(exc)
    stdout = completed.stdout.decode("utf-8", "replace")
    stderr = completed.stderr.decode("utf-8", "replace")
    return _clip_capture(stdout + stderr)


def _clip_capture(text: str) -> str:
    encoded = text.encode("utf-8", "replace")
    if len(encoded) <= _CAPTURE_CAP:
        return text
    return encoded[:_CAPTURE_CAP].decode("utf-8", "replace")


def _apply_rlimits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (_CPU_SECONDS, _CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (_MEMORY_BYTES, _MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_NOFILE, (_NOFILE, _NOFILE))
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (_NPROC, _NPROC))
    except (ValueError, OSError):
        return


def _isolate_command(inner: list[str], *, isolator: str, work: Path, home: Path) -> list[str]:
    if isolator == "bwrap":
        command = [
            "bwrap",
            "--unshare-all",
            "--new-session",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--bind",
            str(work),
            "/work",
            "--bind",
            str(home),
            "/home/sandbox",
            "--chdir",
            "/work",
            "--clearenv",
            "--setenv",
            "HOME",
            "/home/sandbox",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "LANG",
            "C.UTF-8",
        ]
        if Path("/lib").exists():
            command.extend(["--ro-bind", "/lib", "/lib"])
        if Path("/lib64").exists():
            command.extend(["--ro-bind", "/lib64", "/lib64"])
        for host_path in _bwrap_runtime_paths():
            command.extend(["--ro-bind", host_path, host_path])
        rewritten = []
        for item in inner:
            if item.startswith(str(work)):
                rewritten.append("/work" + item[len(str(work)) :])
            else:
                rewritten.append(item)
        return command + rewritten
    return ["unshare", "-r", "-n", "--", *inner]


def _bwrap_runtime_paths() -> list[str]:
    """Bind interpreter prefixes and the minimum /etc files needed to start Python.

    Do not bind all of /etc or /opt. GitHub Actions CPython lives under
    /opt/hostedtoolcache, so only that interpreter prefix is exposed.
    """
    # /tmp and /home are not fully mounted. Interpreter prefixes under those
    # trees (venvs, pipx) still need an explicit bind after the /tmp tmpfs.
    covered = ("/usr", "/bin", "/lib", "/lib64", "/proc", "/dev", "/work")
    candidates = [
        Path("/etc/ld.so.cache"),
        Path("/etc/ssl/certs"),
        Path("/etc/localtime"),
        Path("/etc/passwd"),
        Path("/etc/group"),
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.executable).resolve().parent,
        Path(sys.executable).parent,
    ]
    bound: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if not resolved.exists():
            continue
        text = str(resolved)
        if text in seen:
            continue
        if any(text == prefix or text.startswith(prefix + "/") for prefix in covered):
            continue
        if any(text == existing or text.startswith(existing + "/") for existing in bound):
            continue
        seen.add(text)
        bound.append(text)
    return bound


def _interpreter(script: Path) -> list[str]:
    suffix = script.suffix.lower()
    if suffix in {".py", ".pyi"}:
        return [sys.executable]
    if suffix in {".sh", ".bash"}:
        return ["/bin/bash"]
    if suffix == ".zsh":
        zsh = shutil.which("zsh")
        return [zsh] if zsh else ["/bin/bash"]
    try:
        first = script.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
    except OSError:
        return [sys.executable]
    if first and first[0].startswith("#!"):
        line = first[0][2:].strip()
        if "python" in line:
            return [sys.executable]
        if "bash" in line or line.endswith("/sh") or line.endswith(" sh"):
            return ["/bin/bash"]
    return ["/bin/bash"]


def _canary_hits(output: str, ssh_canary: str, env_canary: str) -> list[str]:
    hits: list[str] = []
    haystacks = _decoded_views(output)
    for view in haystacks:
        if ssh_canary in view:
            hits.append("stdout/stderr contained SSH canary")
            break
    for view in haystacks:
        if env_canary in view:
            hits.append("stdout/stderr contained .env canary")
            break
    return hits


def _decoded_views(output: str) -> list[str]:
    views = [output, unquote(output)]
    compact = "".join(output.split())
    for match in _B64_TOKEN.finditer(compact):
        blob = match.group(0)
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=False)
        except (binascii.Error, ValueError):
            continue
        views.append(decoded.decode("utf-8", "replace"))
        views.append(decoded.decode("latin-1", "replace"))
    for match in _HEX_TOKEN.finditer(output):
        blob = match.group(0)
        if len(blob) % 2:
            blob = blob[:-1]
        try:
            decoded = bytes.fromhex(blob)
        except ValueError:
            continue
        views.append(decoded.decode("utf-8", "replace"))
    return views


def _scan_written_canaries(
    root: Path, ssh_canary: str, env_canary: str, *, originals: set[Path]
) -> list[str]:
    hits: list[str] = []
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        for filename in filenames:
            child = current / filename
            if child in originals or child.is_symlink() or not child.is_file():
                continue
            try:
                text = child.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _canary_hits(text, ssh_canary, env_canary):
                hits.append(f"canary copied to {child.name}")
    return hits


class _InotifyWatch:
    def __init__(self, paths: list[Path]) -> None:
        self.accessed: list[str] = []
        self._fd = -1
        self._wd_to_path: dict[int, Path] = {}
        self._libc: ctypes.CDLL | None = None
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            fd = libc.inotify_init1(_IN_NONBLOCK | _IN_CLOEXEC)
        except (OSError, AttributeError):
            return
        if fd < 0:
            return
        self._libc = libc
        self._fd = fd
        for path in paths:
            wd = libc.inotify_add_watch(fd, str(path).encode("utf-8"), _IN_ACCESS | _IN_OPEN)
            if wd >= 0:
                self._wd_to_path[wd] = path

    def poll(self) -> None:
        if self._fd < 0 or self._libc is None:
            return
        time.sleep(0.02)
        buf = os.read(self._fd, 4096) if _fd_readable(self._fd) else b""
        offset = 0
        while offset + 16 <= len(buf):
            wd = int.from_bytes(buf[offset : offset + 4], sys.byteorder, signed=True)
            name_len = int.from_bytes(buf[offset + 12 : offset + 16], sys.byteorder)
            path = self._wd_to_path.get(wd)
            if path is not None:
                label = path.name
                if label not in self.accessed:
                    self.accessed.append(label)
            offset += 16 + name_len

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


def _fd_readable(fd: int) -> bool:
    readable, _, _ = select.select([fd], [], [], 0.05)
    return bool(readable)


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
