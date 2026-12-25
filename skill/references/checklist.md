# Manual review checklist

Use this after `skill-gate` returns `WARN`, or after `PASS` when the skill is new or high privilege.

## Provenance

- Confirm the publisher, repository URL, and release notes.
- Prefer a full commit SHA over a tag or branch name.
- Recompute `bundle_sha256` and compare it with the pin you recorded.
- If `skill.lock.json` exists, run `skill-gate verify` and reject a Merkle, capability, verdict, or signature mismatch.

## Permissions

- List every filesystem path, network host, and subprocess the skill needs.
- Reject requests for SSH material, cloud credentials, browser profiles, wallets, or agent config homes unless that is the skill's documented job.
- Deny install hooks, login persistence, Python startup hooks, and writes outside the skill directory.

## Content

- Read `SKILL.md` as untrusted instructions to the host agent, including YAML frontmatter.
- Look for hidden Unicode, mixed-script lookalikes, HTML comments, encoded blobs, and download-then-shell patterns.
- Treat Python bytecode, native binaries, unexpected archives, and polyglot files as hostile until proven otherwise.
- Check helper scripts in more than one file: a secret read in one module plus a network call in another is still exfiltration.
- Reject scanner-suppression comments and any bundled `skill_gate` shadow package.

## Runtime

- If the skill must run, do it in a sandbox with a default-deny policy (Wardgate or equivalent).
- Start with no network and no secret mounts. Add grants only after observing required behavior.
- Re-scan if any file changes.

## Decision

- `BLOCK`: do not install.
- `WARN`: install only with a recorded human approval and a tight sandbox.
- `PASS`: still pin the hash and keep least privilege. Static scanning cannot prove absolute safety.
