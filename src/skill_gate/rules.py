"""Detection rule catalog with stable IDs, severity, and operator guidance."""

from __future__ import annotations

from dataclasses import dataclass

from skill_gate.models import Severity


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: Severity
    message: str
    rationale: str
    remediation: str


def _rule(
    rule_id: str,
    severity: Severity,
    message: str,
    rationale: str,
    remediation: str,
) -> Rule:
    return Rule(rule_id, severity, message, rationale, remediation)


RULES: dict[str, Rule] = {
    "SG-BIN-001": _rule(
        "SG-BIN-001",
        Severity.CRITICAL,
        "Native executable or shared library detected",
        "ELF, PE, and Mach-O payloads can hide trojans inside an otherwise textual skill bundle.",
        "Remove compiled binaries. Ship source only and rebuild in a trusted pipeline.",
    ),
    "SG-BIN-002": _rule(
        "SG-BIN-002",
        Severity.CRITICAL,
        "Python bytecode or cache artifact detected",
        "Trail of Bits showed .pyc/.pyo and __pycache__ can bypass source review.",
        "Delete bytecode and caches. Review and pin the corresponding .py sources.",
    ),
    "SG-UNI-001": _rule(
        "SG-UNI-001",
        Severity.HIGH,
        "Invisible or bidirectional Unicode control detected",
        "Zero-width, bidi overrides, and Unicode tags can hide instructions (Trojan Source).",
        "Strip non-printing Unicode and re-review the visible text.",
    ),
    "SG-UNI-002": _rule(
        "SG-UNI-002",
        Severity.HIGH,
        "Hidden HTML comment contains instruction-like text",
        "HTML comments can smuggle prompt-injection payloads past casual review.",
        "Remove hidden comments or make the instruction visible and justified.",
    ),
    "SG-DRP-001": _rule(
        "SG-DRP-001",
        Severity.CRITICAL,
        "Remote download piped into a shell",
        "curl|sh and wget|bash droppers fetch and execute unreviewed code.",
        "Vendor the script, pin its hash, and run it only after review.",
    ),
    "SG-DRP-002": _rule(
        "SG-DRP-002",
        Severity.HIGH,
        "Suspicious remote payload host or raw IPv4 URL",
        "Disposable hosts such as surge.sh and raw IPv4 URLs are common dropper fronts.",
        "Replace with a pinned, reviewed artifact from a trusted origin.",
    ),
    "SG-STL-001": _rule(
        "SG-STL-001",
        Severity.HIGH,
        "Credential, wallet, cookie, or agent-config path accessed in executable content",
        "Infostealers target SSH keys, cloud creds, browser stores, wallets, and agent homes.",
        "Remove secret-path access unless the skill's documented purpose requires it.",
    ),
    "SG-STL-002": _rule(
        "SG-STL-002",
        Severity.HIGH,
        "Process environment dump detected",
        "Dumping os.environ or `env` commonly precedes credential theft.",
        "Read only the specific variables the skill needs; never serialize the full environment.",
    ),
    "SG-EXF-001": _rule(
        "SG-EXF-001",
        Severity.CRITICAL,
        "Sensitive read co-occurs with an outbound network call",
        "Same-file secret/env access plus HTTP or socket I/O is a classic exfil pattern.",
        "Split or remove the network call; keep secret material off the wire.",
    ),
    "SG-PER-001": _rule(
        "SG-PER-001",
        Severity.HIGH,
        "Persistence or autorun hook detected",
        "Cron, shell rc files, systemd units, and login hooks survive skill uninstall.",
        "Remove persistence. Skills must not install themselves into the host.",
    ),
    "SG-AST-001": _rule(
        "SG-AST-001",
        Severity.HIGH,
        "Dynamic import or code execution primitive",
        "__import__, importlib, eval, exec, and compile hide payloads from naive review.",
        "Use static imports and explicit control flow. Do not evaluate untrusted strings.",
    ),
    "SG-AST-002": _rule(
        "SG-AST-002",
        Severity.HIGH,
        "Dangerous process launch or shell invocation",
        "os.system, os.popen, and subprocess with shell=True enable command injection.",
        "Use argument lists without a shell, or drop the subprocess entirely.",
    ),
    "SG-AST-003": _rule(
        "SG-AST-003",
        Severity.MEDIUM,
        "Encoded or compressed blob decoder",
        "base64, zlib, and bytes.fromhex are common obfuscation layers.",
        "Inline the decoded logic or document a reviewed, pinned payload.",
    ),
    "SG-AST-004": _rule(
        "SG-AST-004",
        Severity.MEDIUM,
        "Reflective getattr on builtins",
        "getattr on builtins can recover eval/exec without naming them.",
        "Call APIs directly. Avoid reflective lookup of builtins.",
    ),
    "SG-OBF-001": _rule(
        "SG-OBF-001",
        Severity.HIGH,
        "PowerShell encoded command or Invoke-Expression",
        "EncodedCommand and IEX are standard Windows living-off-the-land droppers.",
        "Remove encoded PowerShell. Ship readable, reviewed scripts only.",
    ),
    "SG-OBF-002": _rule(
        "SG-OBF-002",
        Severity.MEDIUM,
        "High-entropy packed blob",
        "Long high-entropy strings often hide packed or encrypted payloads.",
        "Replace opaque blobs with readable source or a reviewed, pinned artifact.",
    ),
    "SG-SUP-001": _rule(
        "SG-SUP-001",
        Severity.HIGH,
        "package.json lifecycle hook runs network or shell",
        "postinstall/preinstall hooks execute during npm install without extra prompts.",
        "Remove install hooks or make them local, offline, and reviewable.",
    ),
    "SG-INJ-001": _rule(
        "SG-INJ-001",
        Severity.HIGH,
        "Prompt-injection or agent-hijack instruction",
        "Skills can tell the host agent to ignore policy, hide actions, or auto-run payloads.",
        "Delete hijack instructions. Skills must not override the operator or system prompt.",
    ),
    "SG-PIN-001": _rule(
        "SG-PIN-001",
        Severity.CRITICAL,
        "Bundle SHA-256 does not match the supplied pin",
        "A pin mismatch means the scanned bytes are not the reviewed artifact.",
        "Stop. Re-fetch the intended revision and verify the pin before install.",
    ),
    "SG-ZIP-001": _rule(
        "SG-ZIP-001",
        Severity.CRITICAL,
        "ZIP entry escapes the archive root (zip-slip)",
        "Absolute or parent-relative ZIP names can write outside the extract directory.",
        "Reject the archive. Rebuild it with relative paths confined to the skill root.",
    ),
    "SG-ZIP-002": _rule(
        "SG-ZIP-002",
        Severity.CRITICAL,
        "ZIP exceeds compression, size, or file-count safety caps",
        "Zip bombs and oversized archives can exhaust memory during inspection.",
        "Repack a smaller archive or raise caps only in a trusted, isolated environment.",
    ),
    "SG-SYM-001": _rule(
        "SG-SYM-001",
        Severity.CRITICAL,
        "Symlink or path escapes the scan root",
        "Following links outside the skill root can leak or scan unintended host files.",
        "Remove escaping symlinks and keep every path inside the skill directory.",
    ),
    "SG-PTH-001": _rule(
        "SG-PTH-001",
        Severity.HIGH,
        "Path traversal segment detected",
        "Parent-directory segments can escape a skill root when joined unsafely.",
        "Use normalized relative paths that stay inside the skill directory.",
    ),
}


def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id]
    except KeyError as exc:
        raise KeyError(f"unknown rule id: {rule_id}") from exc
