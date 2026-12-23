# skill-gate

Zero-dependency static scanner, guard skill, GitHub Action, and Wardgate preflight toolkit for third-party AI agent skills.

`skill-gate` inspects `SKILL.md` files, helper scripts, directories, and archives **without executing them**. Version 0.2.0 adds anti-bypass and evasion hardening on top of the v0.1 detections: nested archives, disguised payloads, Unicode smuggling, de-obfuscation, AST folding, cross-file exfil, and multilingual prompt injection.

It does **not** guarantee safety and will not catch every unknown payload. Static analysis can still be bypassed. Combine a scan with manual review, pinned commit SHAs, and a sandbox such as [Wardgate](https://github.com/monxley/wardgate).

## Quick start

```sh
python3 -m pip install .
skill-gate scan ./candidate-skill
skill-gate scan ./candidate-skill --json
skill-gate scan ./bundle.zip --verify-pin <sha256>
```

From a checkout, without installing:

```sh
PYTHONPATH=src python3 -m skill_gate scan ./candidate-skill
```

Python 3.11+ stdlib only. No runtime third-party packages.

Exit codes: `0` PASS, `10` WARN, `20` BLOCK, `2` scan error.

`--fail-on warn` exits non-zero on WARN or BLOCK. `--fail-on block` exits non-zero only on BLOCK.

## What it scans

| Area | Examples | Rule IDs |
| --- | --- | --- |
| Native / bytecode | ELF, PE, Mach-O, `.pyc`, `__pycache__` | `SG-BIN-*` |
| Unicode | zero-width, bidi, tags, variation selectors, fillers, homoglyphs, hidden HTML comments | `SG-UNI-*` |
| Droppers | `curl\|sh`, encoded shell pipelines, `surge.sh`, raw IPv4 URLs | `SG-DRP-*`, `SG-OBF-003` |
| Infostealers | SSH/AWS/cookies/wallets/agent dirs, browser stores, `os.environ` dumps | `SG-STL-*` |
| Exfil taint | same-file and cross-file secret read + outbound network | `SG-EXF-001`, `SG-EXF-002` |
| Persistence | cron, rc files, systemd/launchd, `sitecustomize.py`, `*.pth` | `SG-PER-*` |
| Python AST | folded `eval`/`exec`, dynamic import, `shell=True`, pickle/ctypes/runpy | `SG-AST-*` |
| JavaScript | `child_process`, `eval`/`Function`, env/fs reads plus `fetch` | `SG-AST-005` |
| Obfuscation | PowerShell encoded commands, packed blobs, decoded malicious payloads | `SG-OBF-*` |
| Supply chain | `package.json` hooks, extra indexes, raw URL deps, `.npmrc` tokens | `SG-SUP-*` |
| Prompt injection | English/Russian hijacks, hidden markup, Markdown URL exfil, frontmatter | `SG-INJ-*` |
| Archives / paths | zip-slip, bombs, encryption, nested depth, polyglots, escaping symlinks | `SG-ZIP-*`, `SG-POL-001`, `SG-SYM-001`, `SG-SIZ-001` |
| Reverse shells | `/dev/tcp`, `nc -e`, `ncat`, `socat`, `mkfifo` | `SG-REV-001` |
| Pinning | deterministic `bundle_sha256`, `--verify-pin` | `SG-PIN-001` |

## Anti-bypass matrix

| Bypass attempt | Defense |
| --- | --- |
| Nested ZIP/TAR/gzip, renamed `.whl`/`.jar`/`.tar.gz` | Magic-byte detection, recursive inspect, depth cap `MAX_ARCHIVE_DEPTH = 3` |
| Encrypted ZIP members, case-colliding names, ZIP symlinks | Findings `SG-ZIP-003`, `SG-ZIP-004`, `SG-SYM-001` instead of abort/skip |
| Spoofed uncompressed size / zip bombs | Chunked stream reads that ignore claimed `file_size` |
| Image/text polyglots, shebang `.txt`, trailing ZIP | `SG-POL-001` plus continued content scan |
| Zero-width, tags, variation selectors, `сurl` / `іgnore` | Expanded `SG-UNI-001` and mixed-script `SG-UNI-003` |
| `c'u'rl`, `\\\n` continuations, `$'\x63url'` | Dual-pass scan of raw and de-obfuscated text |
| Base64 / hex / `%xx` / `\uXXXX` payloads | Bounded in-memory decode (depth 2) and re-scan (`SG-OBF-004`) |
| UTF-16 / UTF-32 `SKILL.md` | BOM and null-interleaved decoding before text rules |
| `"~/.s" + "sh"`, `import_module("req"+"uests")` | Safe AST constant folding; no `eval` |
| Secret read in one file, HTTP in another | Bundle-level `SG-EXF-002` |
| `# skill-gate: ignore` or a fake `skill_gate` package | Markers are ignored and flagged (`SG-SUP-003`) |
| Dropper hidden in `SKILL.md` / HTML / SVG prose | Doc suffixes get dropper, reverse-shell, and injection checks |

Prose that merely mentions `~/.ssh` or `curl` is not treated as a dropper or stealer. Documentation warnings stay readable; actual command payloads still block.

## Guard skill

Copy or install [`skill/`](skill/) into the agent skill path. The skill tells the agent to run `skill-gate` **before** installing, copying, trusting, or executing any third-party skill, repo, ZIP, or `SKILL.md`.

## GitHub Action

```yaml
- uses: monxley/skill-gate@v0.2.0
  with:
    path: skills/
    fail-on: block
    upload-sarif: "true"
```

Pin the action to a reviewed commit SHA in production. This repository does not publish the `v0.2.0` tag until the owner reviews the release.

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

The `skill-gate/v1` required fields are unchanged in 0.2.0.

## Bundling inside another skill

`skill-gate` is a normal Python package. Vendor `src/skill_gate/` or install the wheel, then call `python3 -m skill_gate scan <path>`. A zipapp also works:

```sh
python3 -m zipapp src -m "skill_gate.cli:main" -o skill-gate.pyz
python3 skill-gate.pyz scan ./candidate-skill
```

A candidate bundle that ships its own `skill_gate` package is treated as a shadow scanner and blocked.

## Limitations

- Static scanning never executes the skill, so runtime-only payloads can hide.
- Heuristics can miss novel obfuscation and can still false-positive on unusual but honest code.
- Nested inspection is bounded; a finding is raised when the depth cap is exceeded, but exotic archive formats outside ZIP/TAR/gzip/bzip2/xz are not fully parsed.
- In-memory decoding is bounded in depth and size. Deep or custom encodings can still hide content.
- A `PASS` is not a safety proof. Review provenance, pin hashes, and run untrusted skills under Wardgate or an equivalent sandbox.

## License

Apache-2.0. Copyright Davyd Borisov.
