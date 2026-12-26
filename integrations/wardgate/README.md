# Wardgate integration

`skill-gate` is a preflight scanner. [Wardgate](https://github.com/monxley/wardgate) is the runtime sandbox and MCP policy gateway. Use both: scan the skill bytes first, then wrap any resulting server with a least-privilege Wardgate policy.

## Invoke skill-gate as a preflight gate

```sh
skill-gate scan ./candidate-skill --json
echo $?   # 0 PASS, 10 WARN, 20 BLOCK, 2 scan error
```

Fail closed:

- Exit `20` or `2`: do not install, copy, or wrap the skill.
- Exit `10`: require human review (`skill/references/checklist.md`) before any Wardgate wrap.
- Exit `0`: continue, still pin `bundle_sha256`.

Optional pin check:

```sh
skill-gate scan ./candidate-skill --json --verify-pin "$BUNDLE_SHA256"
```

## Consume the `skill-gate/v1` JSON / SARIF contract

`--json` writes a deterministic report:

- `schema`: always `skill-gate/v1`
- `verdict`: `PASS` | `WARN` | `BLOCK`
- `bundle_sha256`: pin this value
- `findings[]`: `rule_id`, `severity`, `path`, optional `line` and redacted `snippet` (max 140 chars)

Validate with [`contract-schema.json`](contract-schema.json).

`--sarif` writes SARIF 2.1.0 for GitHub code scanning or any SARIF consumer.

`--wardgate-preflight` writes a smaller hook object: `allow_install`, `block_reasons`, `warn_reasons`, `bundle_sha256`, and `policy_yaml`.

## Apply the starter YAML policy

```sh
skill-gate scan ./candidate-skill --emit-wardgate-policy > policy.yaml
wardgate validate-policy --policy policy.yaml
wardgate wrap --policy policy.yaml -- your-mcp-server
```

The emitted policy matches Wardgate v1 (`deny_unknown_fields`):

- `version: 1`
- default `action: deny`
- empty sandbox grants
- catch-all tool rule `*` with `action: deny`

Start from [`example-wardgate-policy.yaml`](example-wardgate-policy.yaml), then add only the tools and paths the reviewed skill needs.

## Recommended Rust-side contract for a future `wardgate skill scan`

If Wardgate later shells out to skill-gate or reimplements the gate:

1. Exec `skill-gate scan <path> --json` with a timeout; never import the skill.
2. Parse JSON and reject unknown `schema` values other than `skill-gate/v1`.
3. Map exit codes: `0` allow, `10` require approval, `20`/`2` deny.
4. Persist `bundle_sha256` next to the Wardgate policy and refuse wrap on pin mismatch.
5. Load `--emit-wardgate-policy` output only after schema validation of the scan report.
6. Keep Wardgate's own request/response scanner; skill-gate does not replace runtime inspection.

Do not treat a `PASS` as a safety guarantee. Static analysis can be bypassed; keep Landlock/seccomp and default-deny policy in the path.

The `skill-gate/v1` JSON contract remains backward-compatible in scanner 0.5.0. Required fields are unchanged. An optional `metrics` object may be present.
