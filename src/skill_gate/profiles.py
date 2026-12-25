"""Scan profiles and resolved size caps."""

from __future__ import annotations

import re
from dataclasses import dataclass

PROFILE_SKILL = "skill"
PROFILE_RELEASE = "release"
PROFILES = (PROFILE_SKILL, PROFILE_RELEASE)

DEFAULT_MAX_FILES = 4_000
DEFAULT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024

RELEASE_MAX_FILES = 20_000
RELEASE_MAX_BYTES = 2 * 1024 * 1024 * 1024
RELEASE_MAX_FILE_BYTES = 512 * 1024 * 1024

RELEASE_ASSET_SUFFIXES = {
    ".blend",
    ".blend1",
    ".cube",
    ".spi1d",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".exr",
    ".hdr",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".zst",
    ".ptx",
    ".cubin",
    ".fatbin",
}
_NATIVE_SUFFIXES = {".so", ".dylib", ".dll", ".exe"}
_SHARED_OBJECT = re.compile(r"\.so(?:\.\d+)*$", re.IGNORECASE)
_TEXTISH_SUFFIXES = {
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
    ".rb",
    ".pl",
    ".php",
}


@dataclass(frozen=True, slots=True)
class ScanConfig:
    profile: str
    max_files: int
    max_bytes: int
    max_file_bytes: int

    @property
    def release(self) -> bool:
        return self.profile == PROFILE_RELEASE


def resolve_scan_config(
    *,
    profile: str = PROFILE_SKILL,
    max_files: int | None = None,
    max_bytes: int | None = None,
    max_file_bytes: int | None = None,
) -> ScanConfig:
    if profile not in PROFILES:
        raise ValueError(f"unknown scan profile: {profile}")
    if profile == PROFILE_RELEASE:
        files = RELEASE_MAX_FILES if max_files is None else max_files
        total = RELEASE_MAX_BYTES if max_bytes is None else max_bytes
        per_file = RELEASE_MAX_FILE_BYTES if max_file_bytes is None else max_file_bytes
    else:
        files = DEFAULT_MAX_FILES if max_files is None else max_files
        total = DEFAULT_MAX_BYTES if max_bytes is None else max_bytes
        per_file = DEFAULT_MAX_FILE_BYTES if max_file_bytes is None else max_file_bytes
    return ScanConfig(
        profile=profile,
        max_files=files,
        max_bytes=total,
        max_file_bytes=per_file,
    )


def is_release_asset(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.endswith(suffix) for suffix in RELEASE_ASSET_SUFFIXES)


def is_expected_native_binary(rel: str) -> bool:
    """True when a native binary is an expected compiled-release artifact."""
    path_name = rel.replace("\\", "/")
    name = path_name.rsplit("/", 1)[-1]
    lowered = name.lower()
    suffix = ""
    if "." in lowered[1:]:
        suffix = "." + lowered.rsplit(".", 1)[-1]
    if _SHARED_OBJECT.search(lowered) or suffix in _NATIVE_SUFFIXES:
        return True
    if suffix in _TEXTISH_SUFFIXES:
        return False
    parts = path_name.split("/")
    if "bin" in parts or "lib" in parts:
        return True
    return suffix == ""
