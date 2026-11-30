# Business Logic — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.
# Hardest to verify: you must understand the INTENDED behavior to judge a violation. Read
# workflow_model.md + invariants.json first, then judge each finding against the stated invariant.

Run the 7 base checks + the business-logic gauntlet. Confirmed = an intended invariant was violated
with real impact, reproducibly.

## Business-logic false-positive gauntlet (base check #3)
- [ ] **A real invariant was broken.** The finding cites a specific invariant from `invariants.json`
      and shows it violated (e.g. paid less than price, got another user's resource, reused a one-time
      token, skipped a required step). "Unusual but intended" behavior is not a finding.
- [ ] **Concrete impact.** The violation yields money/access/data/quota advantage — not a cosmetic or
      theoretical oddity. Evidence in `poc/<id>/` (the altered request + the advantaged result).
- [ ] **Reproducible.** Re-running the abuse sequence reproduces the result (for races: reproduced
      across attempts, with the timing/parallelism noted).
- [ ] **Not another agent's bug mislabeled.** Pure object-reference access → access-control/IDOR;
      pure injection → the injection agents. Keep business-logic for invariant/workflow violations.
- [ ] **In scope; test accounts; reversible** (no real funds moved / real orders completed).

## Replay-before-blocked gate (a `blocked: needs-browser/server-action/OOB` verdict requires a prior captured-session replay)
A `blocked` verdict whose reason is `needs-browser` / `needs-server-action` / `needs-oob` is valid ONLY if the
executor FIRST auto-attempted the captured-session replay (`scripts/replay_server_action.py` →
`confirm_via_captured_session` against `proxy-context/http_history.json`) and it returned `unavailable` (no
captured session) or `not-confirmed`. If a captured session existed — a `proxy-context/http_history.json`
`exchanges[]` server-action entry, or `hunt_plan.json session_state.status == "live"` — and the replay was
never attempted, BOUNCE the verdict `needs-evidence` ("attempt the captured-session replay first"); it may NOT
read `blocked` while a captured session sits unused (the recorded output-loss pattern). A `not-confirmed`
replay leaves the finding a CANDIDATE — never `accepted`; the benign value-marker / state readback that
confirms it is never a destructive action. This gate ADDS to, and never relaxes, the per-finding cvss +
evidence_score floors below.

## CVSS integrity
Rate by business impact (free goods, privilege, fund movement). These often don't map cleanly to
CVSS — state the business impact explicitly alongside any vector. Justify from the evidenced advantage.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "business-logic-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["invariant 'price server-side' violated: negative quantity credited balance; reproduced x3; test account"],
  "scope_ok": true, "notes": "no real funds moved; order voided after confirm" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
