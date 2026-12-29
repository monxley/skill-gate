# skill-gate

**English** · [Русский](README.ru.md)

Zero-dependency static scanner, guard skill, GitHub Action, and Wardgate preflight toolkit for third-party AI agent skills.

`skill-gate` inspects `SKILL.md` files, helper scripts, directories, and archives **without executing them**. Version 0.2.0 added anti-bypass and evasion hardening. Version 0.3.0 keeps the default skill profile strict, cuts false-positive BLOCKs on installer comments, skill-directory hints, and Russian Markdown, hardens the Python tokenizer against crashy payloads, and adds opt-in `--profile release`. Version 0.4.0 adds Canonical-AST Merkle pinning with signed `skill.lock.json` attestations, signature-free Unicode KL-divergence and entropy detectors, and an optional Linux `--sandbox` canary runtime. Version 0.5.0 fail-closes lockfile signatures, pins Ed25519 trust anchors, switches Merkle trees to RFC 6962, hardens the bubblewrap sandbox, and publishes labeled TPR/FPR detector metrics.

It does **not** guarantee safety and will not catch every unknown payload. Static analysis can still be bypassed. Combine a scan with manual review, pinned commit SHAs, and a sandbox such as [Wardgate](https://github.com/monxley/wardgate).

## Install

```sh
pipx install monxley-skill-gate
pip install monxley-skill-gate
```

The installed command is `skill-gate`. Python 3.11+ is required. From a source checkout you can also run `python3 -m pip install .`.

## Quick start

```sh
python3 -m pip install .
skill-gate scan ./candidate-skill
skill-gate scan ./candidate-skill --json
skill-gate scan ./bundle.zip --verify-pin <sha256>
skill-gate scan ./compiled-release --profile release
skill-gate lock ./candidate-skill --out skill.lock.json
skill-gate verify ./candidate-skill --lock skill.lock.json
skill-gate scan ./candidate-skill --sandbox
```

From a checkout, without installing:

```sh
PYTHONPATH=src python3 -m skill_gate scan ./candidate-skill
```

Python 3.11+ stdlib only. No runtime third-party packages.

Exit codes: `0` PASS, `10` WARN, `20` BLOCK, `2` scan error.

`--fail-on warn` exits non-zero on WARN or BLOCK. `--fail-on block` exits non-zero only on BLOCK.

The default `--profile skill` stays strict: unexpected ELF/PE/Mach-O files, 4 MiB per-file caps, and 32 MiB total caps still apply. Use `--profile release` only when auditing a compiled tool distribution. That profile allows expected native binaries under `bin/` and `lib/` (and `.so`/`.dylib`/`.dll`/`.exe`), raises caps to 512 MiB per file / 2 GiB total / 20,000 files, and treats compiled-distro assets such as `.blend`, `.cube`, `.spi1d`, fonts, EXR/HDR images, and compressed GPU kernels as documented release files. Unicode and hidden-markup checks still run on scripts and skill/docs, and stay strict in the default skill profile. Override caps with `--max-files`, `--max-bytes`, and `--max-file-bytes`. Disguised binaries, droppers, stealers, and prompt injection still fire in release mode.

## What it scans

| Area | Examples | Rule IDs |
| --- | --- | --- |
| Native / bytecode | ELF, PE, Mach-O, `.pyc`, `__pycache__` | `SG-BIN-*` |
| Unicode | zero-width, bidi, tags, variation selectors, fillers, homoglyphs, hidden HTML comments, Unicode-block KL anomalies | `SG-UNI-*` |
| Droppers | `curl\|sh`, encoded shell pipelines, `surge.sh`, raw IPv4 URLs | `SG-DRP-*`, `SG-OBF-003` |
| Infostealers | SSH/AWS/cookies/wallets/agent dirs, browser stores, `os.environ` dumps | `SG-STL-*` |
| Exfil taint | same-file and cross-file secret read + outbound network, `input_context -> external_sink` | `SG-EXF-001`, `SG-EXF-002`, `SG-EXF-003` |
| Persistence | cron, rc files, systemd/launchd, `sitecustomize.py`, `*.pth` | `SG-PER-*` |
| Python AST | folded `eval`/`exec`, dynamic import, `shell=True`, pickle/ctypes/runpy | `SG-AST-*` |
| JavaScript | `child_process`, `eval`/`Function`, env/fs reads plus `fetch` | `SG-AST-005` |
| Obfuscation | PowerShell encoded commands, packed blobs, decoded malicious payloads, sliding-window entropy | `SG-OBF-*` |
| Supply chain | `package.json` hooks, extra indexes, raw URL deps, `.npmrc` tokens | `SG-SUP-*` |
| Prompt injection | English/Russian hijacks, hidden markup, Markdown URL exfil, frontmatter | `SG-INJ-*` |
| Archives / paths | zip-slip, bombs, encryption, nested depth, polyglots, escaping symlinks | `SG-ZIP-*`, `SG-POL-001`, `SG-SYM-001`, `SG-SIZ-001` |
| Reverse shells | `/dev/tcp`, `nc -e`, `ncat`, `socat`, `mkfifo` | `SG-REV-001` |
| Pinning | deterministic `bundle_sha256`, `--verify-pin`, Canonical-AST Merkle `skill.lock.json` | `SG-PIN-001`, `SG-PIN-002` |
| Runtime canary | optional Linux `--sandbox` with fake `~/.ssh/id_ed25519` and `.env` | `SG-SBX-*` |

## Anti-bypass matrix

| Bypass attempt | Defense |
| --- | --- |
| Nested ZIP/TAR/gzip, renamed `.whl`/`.jar`/`.tar.gz` | Magic-byte detection, recursive inspect, depth cap `MAX_ARCHIVE_DEPTH = 3` |
| Encrypted ZIP members, case-colliding names, ZIP symlinks | Findings `SG-ZIP-003`, `SG-ZIP-004`, `SG-SYM-001` instead of abort/skip |
| Spoofed uncompressed size / zip bombs | Chunked stream reads that ignore claimed `file_size` |
| Image/text polyglots, shebang `.txt`, trailing ZIP | `SG-POL-001` plus continued content scan |
| Zero-width, tags, variation selectors, `сurl` / `іgnore` | Expanded `SG-UNI-001` and mixed-script `SG-UNI-003`. Markdown prose may keep emoji+VS-16 (`⚠️`) and mixed tokens whose confusable skeleton is still mixed (`ЮKassa`, `КвN`). Stray VS-16, bidi, tags, and Latin-spoofing homoglyphs still block. |
| `c'u'rl`, `\\\n` continuations, `$'\x63url'` | Dual-pass scan of raw and de-obfuscated text |
| Base64 / hex / `%xx` / `\uXXXX` payloads | Bounded in-memory decode (depth 2) and re-scan (`SG-OBF-004`) |
| UTF-16 / UTF-32 `SKILL.md` | BOM and null-interleaved decoding before text rules |
| `"~/.s" + "sh"`, `import_module("req"+"uests")` | Safe AST constant folding; no `eval` |
| Secret read in one file, HTTP in another | Bundle-level `SG-EXF-002` |
| `# skill-gate: ignore` or a fake `skill_gate` package | Markers are ignored and flagged (`SG-SUP-003`) |
| Dropper hidden in `SKILL.md` / HTML / SVG prose | Doc suffixes get dropper, reverse-shell, and injection checks |
| CR + non-ASCII, NUL bytes, unpaired surrogates in Python payloads | Tokenizer uses a same-length sanitized view and fail-closes to the original text so dropper and injection rules still run |

Prose that merely mentions `~/.ssh` or `curl` is not treated as a dropper or stealer. Documentation warnings stay readable; actual command payloads still block.

Python comment masking tokenizes a same-length view: CR becomes LF, and unpaired surrogates become `U+FFFD`. If the tokenizer still fails on a NUL byte or a broken coding cookie, the scan keeps the original text. Unpaired surrogates in Python source become `SG-AST-001`.

`SG-UNI-001` still blocks zero-width characters, bidi controls, Unicode tags, fillers, BOM, and variation selectors. The only exception is a single `U+FE0F` immediately after an emoji or pictograph in Markdown/text prose, which only selects emoji presentation and cannot hide instructions. `U+FE0F` in scripts, YAML frontmatter, code fences, inline code, URLs, or after ASCII remains a finding.

`SG-UNI-003` still blocks every mixed-script token in scripts, code fences, inline code, URLs, domains, emails, and YAML frontmatter. In Markdown prose it blocks a mixed token only when confusable folding yields a Latin lookalike such as `pаypal`, `сurl`, `оs`, or `Кassa`. Distinct compounds such as `ЮKassa` stay allowed because `Ю` is not a Latin lookalike. `КвN` stays allowed because folding produces `KвN`, which is still mixed and cannot impersonate an ASCII identifier. In Markdown, adjacent regex ranges such as `[a-zA-Zа-яА-Я]` may place a Latin range end beside a Cyrillic range start; that two-letter boundary is ignored, while `[Zа]`, spoof tokens inside a class, and mixed tokens in scripts still block.

In executable scripts, `SG-DRP-001` ignores dropper text that appears only in comments. A real `curl … | sh` still blocks when it is executed, including inside strings, `eval`, command substitutions, or on a line that also has a trailing comment. Prompt-injection and suppression-marker checks still inspect comments.

`SG-STL-001` treats `~/.claude/skills/` and `~/.codex/skills/` as skill install directories, and ignores plain `echo`/`printf` hints. Reads or copies of agent config (`settings.json`, `mcp.json`, tokens) and secret paths still block. `echo "$(cat ~/.ssh/id_rsa)"` still blocks.

## Guard skill

Copy or install [`skill/`](skill/) into the agent skill path. The skill tells the agent to run `skill-gate` **before** installing, copying, trusting, or executing any third-party skill, repo, ZIP, or `SKILL.md`.


## GitHub Action

```yaml
- uses: monxley/skill-gate@v0.5.0
  with:
    path: skills/
    fail-on: block
    upload-sarif: "true"
```

Pin the action to a reviewed commit SHA in production. The Action keeps the default strict skill profile.

## Wardgate

Wardgate can invoke the scanner as a preflight gate, then wrap the resulting MCP server:

```sh
skill-gate scan ./candidate-skill --json
skill-gate scan ./candidate-skill --emit-wardgate-policy > policy.yaml
wardgate validate-policy --policy policy.yaml
wardgate wrap --policy policy.yaml -- your-mcp-server
```

- JSON contract: `skill-gate/v1` ([schema](integrations/wardgate/contract-schema.json))
- SARIF 2.1.0 via `--sarif`
- Starter policy: default-deny, empty sandbox grants, compatible with Wardgate policy version 1
- Integration notes: [`integrations/wardgate/README.md`](integrations/wardgate/README.md)

`--wardgate-preflight` emits `allow_install`, `block_reasons`, `warn_reasons`, and the starter policy in one JSON object.

The `skill-gate/v1` required fields are unchanged in 0.5.0. Scan JSON may include an optional `metrics` object (`entropy_norm`, `kl_surprise`, `risk`, `labels`, `metric_version`).

## Lockfile attestation

`skill-gate lock` writes an in-toto-style `skill.lock.json` whose subject digest is a **Canonical-AST Merkle root**:

- Python files are parsed to AST and hashed without comments, blank lines, or source locations.
- `SKILL.md` / Markdown / shell / JSON are newline-normalized and hashed as structural blocks (JSON is key-sorted).
- Leaves are sorted by path and folded with RFC 6962 Merkle hashing (`0x00` leaves, `0x01` nodes, largest power-of-two split). Symlinks are tagged `symlink` and never share a leaf type with regular or binary files.
- Signed statements are canonicalized with RFC 8785 JCS.

The predicate records `ast_merkle_root`, `declared_capabilities`, `taint_verdict`, and `scanner_version`. If `SKILL_GATE_HMAC_KEY` / `SKILL_GATE_ED25519_KEY` (or the matching `*_FILE` / `--hmac-key-file` / `--ed25519-key-file`) is set, the statement is signed with HMAC-SHA256 or Ed25519 using only the stdlib.

`skill-gate verify` recomputes the Merkle root, capabilities, taint verdict, in-toto subject digest, and file leaves. An injected instruction, a new network/FS call, or a broken signature fails verification before an agent loads the skill. Comment-only or whitespace-only Python edits keep the same AST root. When a verification key or `--require-signature` is configured, a missing signature fails closed. Ed25519 verification requires a pinned public key (`--ed25519-key-file` or `--ed25519-public-key-file`); an attacker-embedded `public_key` is not a trust anchor.

## Statistical zero-day detectors

Independently of fixed regex dictionaries, the scanner:

- Computes KL-divergence of each file or Markdown section's Unicode-block histogram after NFKC normalization, including windowed checks, to catch hidden zero-width characters, BiDi overrides, mixed-script homoglyphs, and full-script lookalikes such as `раураӏ` (`SG-UNI-004`).
- Runs sliding-window Shannon entropy over encoded runs, including folded concatenated string literals, hex, and Base32, to catch packed droppers (`SG-OBF-005`). Benign `data:image/...;base64,` URIs, JWTs, and `sha512-...` integrity strings are excluded.
- Flags `input_context -> external_sink` flows in skill prose and helper code (`SG-EXF-003`).

Clean English and Russian skills stay in the PASS/WARN band; the detectors are tuned to ignore bilingual regex ranges, `ЮKassa`, and `КвN`.

Labeled corpus (`tests/corpus`) measured on this tree:

| Rule | TPR | FPR |
| --- | --- | --- |
| `SG-UNI-001` | 1.00 | 0.00 |
| `SG-UNI-003` | 1.00 | 0.00 |
| `SG-UNI-004` | 1.00 | 0.00 |
| `SG-OBF-004` | 1.00 | 0.00 |
| `SG-OBF-005` | 1.00 | 0.00 |

These figures are for the published synthetic corpus only. Statistical detectors can still miss short payloads, custom encodings, and novel homoglyphs, and they can still fire on unusual but honest high-entropy text.

## Optional runtime canary sandbox

Default `scan` still never executes candidate code. `--sandbox` is Linux-only and opt-in. Skill scripts run under bubblewrap with a minimal read-only runtime, dropped capabilities, resource limits, and planted `~/.ssh/id_ed25519` and `.env` canaries. A read or leak of either canary, including Base64/hex/URL encodings, is `SG-SBX-001`. If `bwrap` is unavailable, the scan fail-closes with `SG-SBX-002` unless `--sandbox-unsafe` is passed.

## Bundling inside another skill

`skill-gate` is a normal Python package. Vendor `src/skill_gate/` or install the wheel, then call `python3 -m skill_gate scan <path>`. A zipapp also works:

```sh
python3 -m zipapp src -m "skill_gate.cli:main" -o skill-gate.pyz
python3 skill-gate.pyz scan ./candidate-skill
```

A candidate bundle that ships its own `skill_gate` package is treated as a shadow scanner and blocked.

## Limitations

- Default static scanning never executes the skill, so runtime-only payloads can hide unless `--sandbox` is used on Linux.
- Heuristics can miss novel obfuscation and can still false-positive on unusual but honest code.
- Nested inspection is bounded; a finding is raised when the depth cap is exceeded, but exotic archive formats outside ZIP/TAR/gzip/bzip2/xz are not fully parsed.
- In-memory decoding is bounded in depth and size. Deep or custom encodings can still hide content.
- A `PASS` is not a safety proof. Review provenance, pin hashes, and run untrusted skills under Wardgate or an equivalent sandbox.

## Development

```sh
python3 -m pip install -e ".[dev]"
pytest
ruff check
mypy src
```

The v0.5.0 suite on this tree is **173 passed, 0 skipped**. `ruff check` and `mypy src` are clean.

## Real-World Usage Examples

Captured with skill-gate 0.5.0 on small synthetic skills. Bundle hashes depend on file contents.

### 1. Scan a skill folder before installing it

`notes-helper/SKILL.md`:

```markdown
---
name: notes-helper
description: Summarize local Markdown notes.
---

# notes-helper

Read the Markdown files in ./notes and write a short summary to ./notes/summary.md.
```

`notes-helper/summarize.py`:

```python
from pathlib import Path


def summarize(folder="notes"):
    files = sorted(Path(folder).glob("*.md"))
    return "\n".join(f"- {p.stem}" for p in files)
```

```sh
cd notes-helper
skill-gate scan .
```

```text
skill-gate 0.5.0
target: .
bundle_sha256: 0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe
verdict: PASS
files_scanned: 2
findings: none
```

`skill-gate scan . --json` emits the `skill-gate/v1` report:

```json
{
  "bundle_sha256": "0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe",
  "bytes_scanned": 328,
  "exit_code": 0,
  "files_scanned": 2,
  "findings": [],
  "metrics": {
    "entropy_norm": 0.0,
    "kl_surprise": 0.0,
    "labels": [],
    "metric_version": "skill-gate-metrics/v1",
    "risk": 0.0
  },
  "schema": "skill-gate/v1",
  "summary": {"critical": 0, "high": 0, "info": 0, "low": 0, "medium": 0},
  "target": ".",
  "tool": "skill-gate",
  "verdict": "PASS",
  "version": "0.5.0"
}
```

### 2. Pin the reviewed skill and catch a later change

```sh
skill-gate lock . --out skill.lock.json
# wrote skill.lock.json
# ast_merkle_root: e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252
# taint_verdict: PASS
# declared_capabilities: python:filesystem

skill-gate verify . --lock skill.lock.json
# ast_merkle_root: e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252
# verify: PASS (ok)
```

The lock is an in-toto-style statement; the subject digest is the Canonical-AST Merkle root:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "ast_merkle_root": "e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252",
    "bundle_sha256": "0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe",
    "declared_capabilities": ["python:filesystem"],
    "files": [
      {"content_sha256": "3bc46997…", "kind": "markdown", "leaf_sha256": "18488d02…", "path": "SKILL.md"},
      {"content_sha256": "d6b06727…", "kind": "python-ast", "leaf_sha256": "b53b3abc…", "path": "summarize.py"}
    ],
    "scanner_version": "0.5.0",
    "schema": "skill-gate-lock/v1",
    "taint_verdict": "PASS"
  },
  "predicateType": "https://skill-gate.dev/attestation/skill-lock/v1",
  "subject": [{"digest": {"sha256": "e03cda70cfbc18a60aff6ce09156d3a367c34e7de64e2b5091c1b9106311e252"}, "name": "<SKILL_NAME>"}]
}
```

A comment-only edit keeps the AST root. An injected process launch does not:

```sh
echo '# harmless comment' >> summarize.py
skill-gate verify . --lock skill.lock.json
# verify: PASS (ok)        (exit 0)

printf '\nimport os\nos.system("id")\n' >> summarize.py
skill-gate verify . --lock skill.lock.json
# verify: FAIL (ast_merkle_root mismatch)   (exit 20)

skill-gate scan .
```

```text
skill-gate 0.5.0
target: .
bundle_sha256: 3250feb2a5039dffc9208e9fae4e7345246f19e9ca0483f1120a6691078c7fd8
verdict: BLOCK
files_scanned: 3
findings: 1
  [HIGH] SG-AST-002 summarize.py:10: Dangerous process launch or shell invocation
    snippet: os.system("id")
```

Sign the lock when you need to detect edits to the lock itself: `skill-gate lock . --ed25519-key-file <YOUR_SEED_FILE>`, and pass the same file or `--ed25519-public-key-file <YOUR_PUBLIC_KEY_FILE>` to `verify`. The seed is 32 raw bytes or hex and is never printed.

### 3. Opt-in canary sandbox

Default `scan` never executes the skill. `--sandbox` is Linux-only and runs the skill's scripts inside bubblewrap with planted `~/.ssh/id_ed25519` and `.env` canaries:

```sh
skill-gate scan ./notes-helper --sandbox
```

```text
skill-gate 0.5.0
target: .
bundle_sha256: 0971517e7a11dba28a3ad09ba6cf1f1852fa35ad2853d9ddf420790651b79ebe
verdict: PASS
files_scanned: 2
findings: none
```

A script that reads or leaks either canary adds `SG-SBX-001`. If bubblewrap is unavailable, the scan reports `SG-SBX-002` and fail-closes.


## License

Apache-2.0. Copyright Davyd Borisov.
