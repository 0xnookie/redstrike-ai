# Security Policy

Redstrike AI is an **offensive security framework**. This policy is about the security of **Redstrike
itself** — the launcher/governor, the CLI, the read-only console, the skills and the scripts in this
repository — **not** about vulnerabilities you discover in *your* targets while using it (those belong to
the target's own disclosure program; see [Scope](#scope) below).

Please read it alongside the [Safety & Authorization](README.md#️-safety--authorization) section of the
README and the Rules-of-Engagement gate [`skills/_contract/roe-gate.md`](skills/_contract/roe-gate.md).

## Supported versions

Security fixes land on the latest released `0.x` minor. Older minors and pre-release/`main` snapshots are
not separately patched — upgrade to the latest release.

| Version | Supported          |
| ------- | ------------------ |
| 0.2.x   | :white_check_mark: |
| < 0.2   | :x:                |

## Reporting a vulnerability

**Please report privately — do not open a public issue, pull request, or discussion for a security bug.**

Use GitHub's private vulnerability reporting: on the repository's **Security** tab choose **“Report a
vulnerability”** (Security Advisories). That opens a private thread with the maintainers; no email address
is required.

Please include, where you can:

- the affected component (launcher / CLI / console / a specific skill or `scripts/<file>.py`) and version
  or commit,
- a clear description and impact,
- minimal, **benign** steps or a proof-of-concept to reproduce,
- any logs or output **with secrets redacted**.

What to expect:

- an acknowledgement within **3 business days**,
- an initial assessment (severity + whether it's in scope for this policy) within about **7 days**,
- coordinated disclosure: we'll agree a timeline with you and credit you in the advisory / `CHANGELOG.md`
  unless you prefer to stay anonymous.

Please give us reasonable time to ship a fix before any public disclosure, and never test against systems,
accounts, or data you are not authorized to touch while researching an issue here.

## Scope

**In scope** — security weaknesses in Redstrike's own code and controls, for example:

- a way to bypass or disable the **scope allowlist** / approval gates / write-gate so an action runs
  out-of-scope or without authorization,
- a bypass of the **tool-gating / fail-closed scope gate / deny-all MCP isolation** on a live-safe engine,
- **secret or engagement-data leakage** — credentials, tokens, client scope, or findings written
  unredacted into logs, reports, or anything git-tracked (engagement data is meant to stay git-ignored),
- the **read-only console** serving engagement data without the intended access control, or a path
  traversal / injection in the console or CLI,
- command/argument injection, unsafe deserialization, or a supply-chain weakness in the launcher, the CLI,
  or the `scripts/` helpers.

**Out of scope**

- Vulnerabilities you find in **your own test targets** while running an engagement — report those to the
  target's security/disclosure program, not here.
- Issues in the **third-party tools** Redstrike orchestrates (the roster in
  [`scripts/tools.manifest`](scripts/tools.manifest)) — report those to their upstream projects.
- Anything that requires using Redstrike **without authorization**, against systems you don't own or lack
  written permission to test. Redstrike is for authorized testing only, and that requirement is not a bug.
- By-design refusals of the underlying AI engine's safety controls (e.g. it declines to build live
  command-and-control / operating-range orchestration). These are intentional safeguards, not
  vulnerabilities; capability questions go through the engine vendor's process, not this repository.

## Responsible use

Redstrike runs **only** against systems you are explicitly authorized to test (pentest engagements,
bug-bounty programs within scope, owned systems, CTFs, research). It ships with a scope allowlist checked
before every active action, human approval gates before exploitation/post-exploitation, benign-PoC +
cleanup rules, and an immutable audit log. Using it to attack systems without authorization is prohibited
and likely illegal. See [`LICENSE`](LICENSE) and the README's
[Safety & Authorization](README.md#️-safety--authorization) section.
