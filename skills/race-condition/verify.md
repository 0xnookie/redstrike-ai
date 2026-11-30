# Race Condition — VERIFY (SEMANTIC gate)
# Inherits _contract/verify-base.md. SUBAGENT, fresh context. Precondition: review.md PASSED.

Run the 7 base checks + the race gauntlet. Confirmed = CONCURRENCY caused an intended invariant to break,
reproducibly, benignly. Re-run the benign, bounded burst.

## Race-condition false-positive gauntlet (base check #3)
- [ ] **The invariant actually broke.** The PoC shows a concrete break: a single-use/limited action
      succeeded N>1 times, a balance/stock became inconsistent, a unique constraint was duplicated, or a
      quota/rate-limit was overrun — evidenced by before/after STATE, not just HTTP 200s.
- [ ] **Concurrency is the cause.** The serial baseline does NOT reproduce it; only the parallel burst
      does. (A limit that's simply absent is a plain logic/authz bug for `business-logic`/`idor`, not a race.)
- [ ] **It's reproducible.** Re-firing the bounded burst breaks the invariant again (control for luck —
      races are probabilistic; a single success with a plausible mechanism + one reproduction is the bar).
- [ ] **Benign + minimal + reverted.** A test account, bounded concurrency (not a flood), and any state
      change was voided/refunded/deleted. No DoS, no real financial movement.
- [ ] **Severity matches impact.** Double-spend/withdrawal → High/Critical; coupon/quota overrun →
      Medium/High; vote/follow inflation → Low/Medium.
- [ ] **Scope + approval.**

## Replay-before-blocked gate (a `blocked: needs-browser/server-action/OOB` verdict requires a prior captured-session replay)
A `blocked` verdict whose reason is `needs-browser` / `needs-server-action` / `needs-oob` is valid ONLY if the
executor FIRST auto-attempted the captured-session replay (`scripts/replay_server_action.py` →
`confirm_via_captured_session` against `proxy-context/http_history.json`, firing the captured single-use
request as a BENIGN, BOUNDED burst) and it returned `unavailable` (no captured session) or `not-confirmed`. If
a captured session existed — a `proxy-context/http_history.json` `exchanges[]` server-action entry, or
`hunt_plan.json session_state.status == "live"` — and the replay was never attempted, BOUNCE the verdict
`needs-evidence` ("attempt the captured-session replay first"); it may NOT read `blocked` while a captured
session sits unused (the recorded output-loss pattern). A `not-confirmed` replay leaves the finding a
CANDIDATE — never `accepted`; the benign bounded-burst + before/after state readback that confirms it stays
benign and reverted, never a destructive action. This gate ADDS to, and never relaxes, the per-finding cvss +
evidence_score floors below.

## CVSS integrity
Rate from the demonstrated business impact of the broken invariant, not the mere existence of a race.

Run `scripts/cvss.py "<CVSS vector>"` for any **Medium+** finding to compute the base score (do not hand-assert it); the gate recomputes and flags drift.

Run `scripts/evidence_score.py --file <skill>/findings.json --id <finding-id> --readback --impact` for **every** finding to compute the 0-100 evidence-sufficiency score + band, write it into the finding's `evidence_score` block, and apply the band as a hard FLOOR (score < 55 KILL / 55-74 DOWNGRADE / >= 75 PASS -- a KILL can never be `accepted`); the gate recomputes the score and flags drift.

## Verdict (write into each finding's review{} block)
```json
"review": { "verdict": "accepted|blocked|rejected|needs-evidence", "reviewer": "race-condition-verify",
  "rubric": {"evidence":"pass","reproducibility":"pass","fp_gauntlet":"pass","cvss":"pass","coverage":"pass","scope":"pass"},
  "false_positive_checks": ["single-use coupon redeemed 4x via a 20-request single-packet burst; serial redemption is blocked (409); reproduced twice; test account; balance refunded"],
  "scope_ok": true, "notes": "bounded concurrency; state reverted; approved" }
```
- `accepted` → `status: verified` → reporting. `rejected`/`needs-evidence` → bounce + re-run.
