"""Command-line interface for skill-gate."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from skill_gate import __version__
from skill_gate.lockfile import (
    LockError,
    load_ed25519_public_key,
    load_ed25519_seed,
    load_hmac_key,
    lock_verdict,
    verify_lock,
    write_lock,
)
from skill_gate.models import (
    EXIT_BLOCK,
    EXIT_ERROR,
    EXIT_PASS,
    EXIT_WARN,
    ScanResult,
    Verdict,
    verdict_exit_code,
)
from skill_gate.profiles import PROFILE_RELEASE, PROFILE_SKILL
from skill_gate.scanner import ScanError, scan_path
from skill_gate.wardgate import emit_wardgate_policy, wardgate_preflight_summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-gate",
        description=(
            "Static security scanner for third-party AI agent skills. "
            "Default scan never executes scanned code."
        ),
    )
    parser.add_argument("--version", action="version", version=f"skill-gate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a skill directory, file, SKILL.md, or ZIP")
    scan.add_argument("path", help="File, directory, or ZIP archive to scan")
    scan.add_argument("--json", action="store_true", help="Emit skill-gate/v1 JSON")
    scan.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0")
    scan.add_argument(
        "--fail-on",
        choices=("warn", "block"),
        default=None,
        help="Exit non-zero on WARN or only on BLOCK (default: emit verdict exit codes)",
    )
    scan.add_argument("--verify-pin", metavar="SHA256", help="Require bundle SHA-256 to match")
    scan.add_argument(
        "--emit-wardgate-policy",
        action="store_true",
        help="Emit a least-privilege Wardgate YAML starter policy",
    )
    scan.add_argument(
        "--wardgate-preflight",
        action="store_true",
        help="Emit the Wardgate preflight JSON contract",
    )
    scan.add_argument(
        "--profile",
        choices=(PROFILE_SKILL, PROFILE_RELEASE),
        default=PROFILE_SKILL,
        help=(
            "skill (default): strict AI-skill scan. "
            "release: opt-in audit of compiled tool distributions "
            "(expected native binaries, larger size caps, Blender/LUT assets)"
        ),
    )
    scan.add_argument(
        "--max-files",
        type=int,
        default=None,
        help="Override the profile file-count cap",
    )
    scan.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        help="Override the profile total-byte cap",
    )
    scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=None,
        help="Override the profile per-file byte cap",
    )
    scan.add_argument(
        "--sandbox",
        action="store_true",
        help=(
            "Linux-only: run skill scripts in an ephemeral bwrap canary sandbox "
            "with fake ~/.ssh/id_ed25519 and .env files"
        ),
    )
    scan.add_argument(
        "--sandbox-unsafe",
        action="store_true",
        help="Allow the incomplete unshare fallback when bubblewrap is unavailable",
    )

    lock = sub.add_parser("lock", help="Write a Canonical-AST Merkle skill.lock.json attestation")
    lock.add_argument("path", help="Skill directory or file to attest")
    lock.add_argument(
        "--out",
        default="skill.lock.json",
        help="Output lockfile path (default: skill.lock.json)",
    )
    lock.add_argument(
        "--hmac-key-file", default=None, help="HMAC key file (or SKILL_GATE_HMAC_KEY)"
    )
    lock.add_argument(
        "--ed25519-key-file",
        default=None,
        help="Ed25519 seed file, 32 raw bytes or hex (or SKILL_GATE_ED25519_KEY)",
    )
    lock.add_argument("--json", action="store_true", help="Emit the lock statement as JSON")

    verify = sub.add_parser("verify", help="Verify a skill tree against skill.lock.json")
    verify.add_argument("path", help="Skill directory or file to verify")
    verify.add_argument("--lock", required=True, help="Path to skill.lock.json")
    verify.add_argument(
        "--hmac-key-file", default=None, help="HMAC key file (or SKILL_GATE_HMAC_KEY)"
    )
    verify.add_argument(
        "--ed25519-key-file",
        default=None,
        help="Ed25519 seed file (or SKILL_GATE_ED25519_KEY)",
    )
    verify.add_argument(
        "--ed25519-public-key-file",
        default=None,
        help="Pinned Ed25519 public key file (or SKILL_GATE_ED25519_PUBLIC_KEY)",
    )
    verify.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed when the lockfile has no signature",
    )
    verify.add_argument("--json", action="store_true", help="Emit the verify result as JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "lock":
        return _cmd_lock(args)
    if args.command == "verify":
        return _cmd_verify(args)
    parser.error("unknown command")
    return EXIT_ERROR


def _cmd_scan(args: argparse.Namespace) -> int:
    for flag, value in (
        ("--max-files", args.max_files),
        ("--max-bytes", args.max_bytes),
        ("--max-file-bytes", args.max_file_bytes),
    ):
        if value is not None and value <= 0:
            print(f"skill-gate: {flag} must be positive", file=sys.stderr)
            return EXIT_ERROR
    try:
        result = scan_path(
            args.path,
            max_files=args.max_files,
            max_bytes=args.max_bytes,
            max_file_bytes=args.max_file_bytes,
            profile=args.profile,
            verify_pin=args.verify_pin,
            sandbox=args.sandbox or args.sandbox_unsafe,
            sandbox_unsafe=args.sandbox_unsafe,
        )
    except ScanError as exc:
        print(f"skill-gate: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json and args.sarif:
        print("skill-gate: --json and --sarif cannot be combined", file=sys.stderr)
        return EXIT_ERROR
    _emit(args, result)
    return _exit_code(result, args.fail_on)


def _cmd_lock(args: argparse.Namespace) -> int:
    try:
        hmac_key = load_hmac_key(key_file=args.hmac_key_file)
        ed25519_seed = load_ed25519_seed(key_file=args.ed25519_key_file)
        payload = write_lock(
            args.path,
            args.out,
            hmac_key=hmac_key,
            ed25519_seed=ed25519_seed,
        )
    except (LockError, OSError, ValueError) as exc:
        print(f"skill-gate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    predicate = payload["predicate"]
    if args.json:
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n")
    else:
        print(f"wrote {args.out}", file=sys.stderr)
        print(f"ast_merkle_root: {predicate['ast_merkle_root']}")
        print(f"taint_verdict: {predicate['taint_verdict']}")
        print(f"declared_capabilities: {', '.join(predicate['declared_capabilities']) or 'none'}")
        if "signature" in payload:
            print(f"signature: {payload['signature']['alg']}")
    verdict = lock_verdict(payload)
    if verdict is None:
        return EXIT_PASS
    return verdict_exit_code(verdict)


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        hmac_key = load_hmac_key(key_file=args.hmac_key_file)
        ed25519_seed = load_ed25519_seed(key_file=args.ed25519_key_file)
        ed25519_public_key = load_ed25519_public_key(key_file=args.ed25519_public_key_file)
        ok, reason, payload = verify_lock(
            args.path,
            args.lock,
            hmac_key=hmac_key,
            ed25519_seed=ed25519_seed,
            ed25519_public_key=ed25519_public_key,
            require_signature=args.require_signature,
        )
    except (LockError, OSError, ValueError) as exc:
        print(f"skill-gate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    predicate = payload.get("predicate", {})
    if args.json:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": ok,
                    "reason": reason,
                    "ast_merkle_root": predicate.get("ast_merkle_root", ""),
                    "schema": "skill-gate-lock/v1",
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
    else:
        print(f"ast_merkle_root: {predicate.get('ast_merkle_root', '')}")
        print(f"verify: {'PASS' if ok else 'FAIL'} ({reason})")
    if ok:
        return EXIT_PASS
    return EXIT_BLOCK


def _emit(args: argparse.Namespace, result: ScanResult) -> None:
    machine = args.json or args.sarif or args.wardgate_preflight or args.emit_wardgate_policy
    if args.json:
        sys.stdout.write(result.to_json())
        return
    if args.sarif:
        sys.stdout.write(result.to_sarif_json())
        return
    if args.wardgate_preflight:
        sys.stdout.write(
            json.dumps(wardgate_preflight_summary(result), indent=2, sort_keys=True) + "\n"
        )
        return
    if args.emit_wardgate_policy:
        sys.stdout.write(emit_wardgate_policy(result))
        return
    if not machine:
        _print_human(result)


def _print_human(result: ScanResult) -> None:
    print(f"skill-gate {result.tool_version}")
    print(f"target: {result.target}")
    print(f"bundle_sha256: {result.bundle_sha256}")
    print(f"verdict: {result.verdict.value}")
    print(f"files_scanned: {result.files_scanned}")
    if not result.findings:
        print("findings: none")
        return
    print(f"findings: {len(result.findings)}")
    for finding in result.sorted_findings():
        loc = f"{finding.path}:{finding.line}" if finding.line else finding.path
        print(f"  [{finding.severity.value}] {finding.rule_id} {loc}: {finding.message}")
        if finding.snippet:
            print(f"    snippet: {finding.snippet}")


def _exit_code(result: ScanResult, fail_on: str | None) -> int:
    verdict_code = verdict_exit_code(result.verdict)
    if fail_on is None:
        return verdict_code
    if fail_on == "warn":
        if result.verdict is Verdict.PASS:
            return EXIT_PASS
        if result.verdict is Verdict.WARN:
            return EXIT_WARN
        return EXIT_BLOCK
    if fail_on == "block":
        if result.verdict is Verdict.BLOCK:
            return EXIT_BLOCK
        return EXIT_PASS
    raise AssertionError(f"unhandled fail-on: {fail_on!r}")


if __name__ == "__main__":
    raise SystemExit(main())
