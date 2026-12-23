# skill-gate

Zero-dependency static scanner, guard skill, GitHub Action, and Wardgate preflight toolkit for third-party AI agent skills.

`skill-gate` inspects `SKILL.md` files, helper scripts, directories, and ZIP archives **without executing them**. It looks for trojans, infostealers, droppers, obfuscation, supply-chain hooks, bytecode smuggling, and prompt injection.

It does **not** guarantee safety and will not catch every unknown payload. Static analysis can be bypassed (see Trail of Bits on Python bytecode). Combine a scan with manual review, pinned commit SHAs, and a sandbox such as [Wardgate](https://github.com/monxley/wardgate).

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
| Unicode | zero-width, bidi overrides, tag characters, hidden HTML comments | `SG-UNI-*` |
| Droppers | `curl\|sh`, `wget\|bash`, `surge.sh`, raw IPv4 URLs | `SG-DRP-*` |
| Infostealers | SSH/AWS/cookies/wallets/agent dirs, `os.environ` dumps | `SG-STL-*` |
| Exfil taint | secret/env read + outbound network in the same Python file | `SG-EXF-001` |
| Persistence | cron, rc files, systemd/launchd hooks | `SG-PER-001` |
| Python AST | `eval`/`exec`, dynamic import, `shell=True`, decoders | `SG-AST-*` |
| Obfuscation | PowerShell `-EncodedCommand` / IEX, packed blobs | `SG-OBF-*` |
| Supply chain | `package.json` `postinstall` with network or shell | `SG-SUP-001` |
| Prompt injection | hijack instructions in `SKILL.md` | `SG-INJ-001` |
| Archives / paths | zip-slip, zip bombs, escaping symlinks | `SG-ZIP-*`, `SG-SYM-001` |
| Pinning | deterministic `bundle_sha256`, `--verify-pin` | `SG-PIN-001` |

Prose that merely mentions `~/.ssh` or `curl` is not treated as a dropper or stealer.

## Guard skill

Copy or install [`skill/`](skill/) into the agent skill path. The skill tells the agent to run `skill-gate` **before** installing, copying, trusting, or executing any third-party skill, repo, ZIP, or `SKILL.md`.

## GitHub Action

```yaml
- uses: monxley/skill-gate@v0.1.0
  with:
    path: skills/
    fail-on: block
    upload-sarif: "true"
```

Pin the action to a reviewed commit SHA in production. This repository does not publish the `v0.1.0` tag until the owner reviews the release.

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

## Bundling inside another skill

`skill-gate` is a normal Python package. Vendor `src/skill_gate/` or install the wheel, then call `python3 -m skill_gate scan <path>`. A zipapp also works:

```sh
python3 -m zipapp src -m "skill_gate.cli:main" -o skill-gate.pyz
python3 skill-gate.pyz scan ./candidate-skill
```

## Limitations

- Static scanning never executes the skill, so runtime-only payloads can hide.
- Heuristics can miss novel obfuscation and can still false-positive on unusual but honest code.
- A `PASS` is not a safety proof. Review provenance, pin hashes, and run untrusted skills under Wardgate or an equivalent sandbox.

## License

Apache-2.0. Copyright Davyd Borisov.
