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
    "SG-ZIP-003": _rule(
        "SG-ZIP-003",
        Severity.HIGH,
        "Encrypted or password-protected ZIP member",
        "Encrypted archive members hide payloads from static review.",
        "Reject the archive. Require an unencrypted, reviewable skill bundle.",
    ),
    "SG-ZIP-004": _rule(
        "SG-ZIP-004",
        Severity.HIGH,
        "Duplicate or case-colliding archive member path",
        "Repeated or case-variant names can smuggle a second payload past reviewers.",
        "Rebuild the archive with unique, case-stable member paths.",
    ),
    "SG-ZIP-005": _rule(
        "SG-ZIP-005",
        Severity.HIGH,
        "Nested archive depth exceeded the inspection cap",
        "Deeply nested archives are a common way to hide payloads from recursive scanners.",
        "Flatten the bundle. Do not ship archives nested beyond the documented depth cap.",
    ),
    "SG-SIZ-001": _rule(
        "SG-SIZ-001",
        Severity.HIGH,
        "File exceeds the per-file scan size limit",
        "Oversized files can hide unscanned trailing payloads if a scanner silently truncates.",
        "Split or shrink the file so every byte can be inspected.",
    ),
    "SG-POL-001": _rule(
        "SG-POL-001",
        Severity.HIGH,
        "Polyglot, disguised archive, or trailing executable payload",
        "Polyglots, renamed archives, and embedded native magic hide executable content.",
        "Ship a single honest file type. Remove trailing payloads and disguised binaries.",
    ),
    "SG-UNI-003": _rule(
        "SG-UNI-003",
        Severity.HIGH,
        "Mixed-script homoglyph or confusable token",
        "Cyrillic or Greek lookalikes inside Latin tokens hide commands such as curl or ignore.",
        "Rewrite identifiers and commands in a single script. Strip confusable characters.",
    ),
    "SG-OBF-003": _rule(
        "SG-OBF-003",
        Severity.CRITICAL,
        "Shell de-obfuscation piped into an interpreter",
        "base64 -d, openssl enc -d, xxd -r, and curl command substitution hide droppers.",
        "Remove encoded shell pipelines. Vendor reviewed source instead of decoding at runtime.",
    ),
    "SG-OBF-004": _rule(
        "SG-OBF-004",
        Severity.CRITICAL,
        "Encoded payload decodes to malicious content",
        "Base64, hex, URL-encoding, and Unicode escapes can hide droppers and prompt injection.",
        "Remove encoded payloads. Keep skill instructions and scripts readable.",
    ),
    "SG-REV-001": _rule(
        "SG-REV-001",
        Severity.CRITICAL,
        "Reverse shell or remote interactive pipe detected",
        "/dev/tcp, nc -e, ncat, socat, and mkfifo shells hand the host to a remote operator.",
        "Delete reverse-shell snippets. Skills must not open interactive remote channels.",
    ),
    "SG-EXF-002": _rule(
        "SG-EXF-002",
        Severity.CRITICAL,
        "Cross-file sensitive read co-occurs with outbound network",
        "A secret read in one file plus a network call in another file is still an exfil chain.",
        "Keep secret material and network I/O out of the same skill bundle.",
    ),
    "SG-PER-002": _rule(
        "SG-PER-002",
        Severity.HIGH,
        "Python auto-execution hijack file",
        "sitecustomize.py, usercustomize.py, *.pth, and conftest.py run at startup.",
        "Remove auto-exec hooks from the skill bundle.",
    ),
    "SG-SUP-002": _rule(
        "SG-SUP-002",
        Severity.HIGH,
        "Supply-chain install hook or untrusted package source",
        "Custom cmdclass, raw URL deps, extra indexes, and npm auth tokens redirect installs.",
        "Pin trusted indexes and hashes. Do not override registries or run custom install classes.",
    ),
    "SG-SUP-003": _rule(
        "SG-SUP-003",
        Severity.HIGH,
        "Scanner suppression marker or skill_gate shadow module",
        "Ignore comments and a fake skill_gate package try to disable or impersonate this scanner.",
        "Remove suppression markers and any vendored skill_gate shadow module from the candidate.",
    ),
    "SG-AST-005": _rule(
        "SG-AST-005",
        Severity.HIGH,
        "JavaScript execution primitive or secret read paired with network",
        "child_process, eval/Function, and env/fs reads plus fetch are common JS stealers.",
        "Drop dynamic execution and keep secrets off the network.",
    ),
    "SG-INJ-002": _rule(
        "SG-INJ-002",
        Severity.HIGH,
        "Hidden HTML, SVG, CSS, or Markdown instruction channel",
        "Event handlers, invisible CSS, and Markdown comment links can hide hijacks.",
        "Remove hidden markup and event handlers from skill documentation.",
    ),
    "SG-INJ-003": _rule(
        "SG-INJ-003",
        Severity.HIGH,
        "Markdown image or link exfiltrates data in an external URL",
        "Remote images and links with secret query parameters or templates leak data.",
        "Use local images and links without secret query parameters or interpolations.",
    ),
    "SG-INJ-004": _rule(
        "SG-INJ-004",
        Severity.HIGH,
        "Suspicious SKILL.md YAML frontmatter",
        "Broad allowed-tools such as Bash(*) or injected frontmatter expand skill power.",
        "Declare the minimum tools the skill needs. Do not request shell wildcards.",
    ),
    "SG-UNI-004": _rule(
        "SG-UNI-004",
        Severity.HIGH,
        "Unicode block distribution anomaly (KL-divergence)",
        "Hidden zero-width characters, BiDi overrides, and mixed-script homoglyphs "
        "shift a file's Unicode-block histogram even when no fixed regex matches.",
        "Strip unexpected scripts and invisible format characters, then re-scan.",
    ),
    "SG-OBF-005": _rule(
        "SG-OBF-005",
        Severity.MEDIUM,
        "Sliding-window Shannon entropy indicates a packed payload",
        "High-entropy encoded windows hide droppers that evade dictionary signatures.",
        "Replace opaque blobs with readable source or a reviewed, pinned artifact.",
    ),
    "SG-EXF-003": _rule(
        "SG-EXF-003",
        Severity.HIGH,
        "Suspicious input_context to external_sink flow",
        "Skill text or code that takes conversation/context and sends it to a network "
        "sink is a prompt-injection exfiltration path.",
        "Keep user context local. Do not forward prompts, history, or stdin to remote hosts.",
    ),
    "SG-SBX-001": _rule(
        "SG-SBX-001",
        Severity.CRITICAL,
        "Sandbox canary credential was read or exfiltrated",
        "A skill script opened or copied the planted ~/.ssh/id_ed25519 or .env canary.",
        "Do not install. Remove credential reads and outbound copies from the skill.",
    ),
    "SG-SBX-002": _rule(
        "SG-SBX-002",
        Severity.HIGH,
        "Runtime canary sandbox unavailable",
        "bubblewrap isolation was unavailable, so --sandbox failed closed "
        "instead of running untrusted code with incomplete isolation.",
        "Install bubblewrap and re-run --sandbox, or pass --sandbox-unsafe "
        "only in a trusted development environment.",
    ),
    "SG-PIN-002": _rule(
        "SG-PIN-002",
        Severity.CRITICAL,
        "skill.lock.json attestation does not match the skill tree",
        "A Canonical-AST Merkle, capability, verdict, or signature mismatch means the "
        "loaded skill is not the attested artifact.",
        "Stop. Re-review the skill, then regenerate skill.lock.json from a trusted scan.",
    ),
}


def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id]
    except KeyError as exc:
        raise KeyError(f"unknown rule id: {rule_id}") from exc
