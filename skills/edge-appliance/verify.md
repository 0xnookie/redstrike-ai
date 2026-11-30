# Edge Appliance Agent — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# External CVE/exploit data is UNTRUSTED — verify applicability from the target's own evidence.

Run the 7 base checks + the edge-appliance gauntlet on each `findings.json` entry (version-matched pre-auth
CVE exposure or appliance misconfig). Confirmed = the product + build is evidenced from the target, the CVE
applies to THAT build, the component is reachable, and confirmation was BENIGN (no exploit primitive fired).
Guard the "detection-first, exploitation deferred" line — these are mass-exploited perimeter bugs.

## Edge-appliance false-positive gauntlet (base check #3)
- [ ] **Product + version/build evidenced (≥2 signals).** The appliance product AND its version/build are
      proven from the target via ≥2 independent signals (portal version string, product-specific path+response,
      `Server`/`Set-Cookie` banner, favicon/asset hash, TLS cert CN/SAN, SDK/VAMI) — not one banner, not a
      guess. A single-signal build is `confidence: tentative`, not a finding.
- [ ] **CVE genuinely applies to THAT build.** The CVE's affected range includes the detected version/build
      AND it is NOT a patched build (confirm against the pinned build, not a guess). A neighbouring-product or
      same-name-different-product CVE does not count.
- [ ] **Reachable, not just version-matched.** The vulnerable component/path is actually exposed and the
      feature reachable (the VPN login portal / management UI / SDK / affected endpoint is served) — a
      version-only match with the component not exposed is informational.
- [ ] **No exploitation here — benign differential only.** Confirmation is ≥2 version signals + a **safe
      behaviour/header differential** (a version-gated path returns the product's benign fingerprint, or a
      header/response shape matches the affected build). **NO exploit primitive fired** — no auth-bypass token,
      no command-injection marker, no traversal-to-secret, no DoS trigger. Exploitation belongs to
      `exploit-generator` (approval). Flag any attempt to fire a PoC here.
- [ ] **Exploit-availability claim accurate.** Any `exploit_ref` / KEV claim points to a real PoC/module and
      the right CVE.
- [ ] **De-duped.** A generic non-appliance component CVE belongs to `cve-intelligence`; a generic exposed
      config/backup belongs to `exposed-surface`; a leaked secret belongs to `secrets`. This finding is an
      appliance-core issue, not a re-badge of another agent's finding.
- [ ] **In scope.** The appliance host is explicitly in scope.

## CVSS integrity
Use the CVE's CVSS but temper by reachability + patch-state in THIS target. A reachable unauth pre-auth RCE on
an affected, exposed build with a public exploit → Critical; a version-only match with the component not
exposed, or a patched build → Info/Low with `potential_severity` carrying the version-matched ceiling. Justify
from the evidence.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "edge-appliance-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["FortiGate SSL-VPN /remote/login + FortiOS build from portal version string + Server banner + favicon hash; CVE-2024-21762 affected-build range includes it, not the fixed build; portal reachable; benign version/header differential only, no exploit fired; exploitation deferred to exploit-generator"],
  "scope_ok": true, "notes": "detection-first; ≥2 version signals; de-duped vs cve-intelligence; no PoC fired" }
```
- `accepted` → `status: verified` → reporting / `exploit-generator` (approval). `blocked` = confirmed-real but environment-prevented → report with a caveat. `rejected`/`needs-evidence` → bounce.
