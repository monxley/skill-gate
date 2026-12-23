# Manual review checklist

Use this after `skill-gate` returns `WARN`, or after `PASS` when the skill is new or high privilege.

## Provenance

- Confirm the publisher, repository URL, and release notes.
- Prefer a full commit SHA over a tag or branch name.
- Recompute `bundle_sha256` and compare it with the pin you recorded.

## Permissions

- List every filesystem path, network host, and subprocess the skill needs.
- Reject requests for SSH material, cloud credentials, browser profiles, wallets, or agent config homes unless that is the skill's documented job.
- Deny install hooks, login persistence, and writes outside the skill directory.

## Content

- Read `SKILL.md` as untrusted instructions to the host agent.
- Look for hidden Unicode, HTML comments, encoded blobs, and download-then-shell patterns.
- Treat Python bytecode, native binaries, and unexpected archives as hostile until proven otherwise.

## Runtime

- If the skill must run, do it in a sandbox with a default-deny policy (Wardgate or equivalent).
- Start with no network and no secret mounts. Add grants only after observing required behavior.
- Re-scan if any file changes.

## Decision

- `BLOCK`: do not install.
- `WARN`: install only with a recorded human approval and a tight sandbox.
- `PASS`: still pin the hash and keep least privilege.
